import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createProxy } from './proxy.mjs';

import { createRequire, registerHooks, stripTypeScriptTypes } from 'node:module';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

async function listen(server) { server.listen(0,'127.0.0.1'); await once(server,'listening'); return 'http://127.0.0.1:'+server.address().port; }
async function setup(t) {
  let mints = 0, cookies = [], lastHeaders, active = true;
  const up = http.createServer((req,res) => {
    if (req.url === '/?token=test') {
      const name = 'dsh-auth-'+createHash('sha256').update(req.headers.host).digest('base64url');
      const pair = `${name}=v1.device${++mints}.sign`; cookies.push(pair);
      res.writeHead(303,{location:'./','set-cookie':pair+'; HttpOnly'}); return res.end();
    }
    lastHeaders = req.headers;
    if (!cookies.includes(req.headers.cookie)) { res.writeHead(401); return res.end(); }
    if(req.url === '/redirect') res.writeHead(303,{location:'/?token=test'});
    else res.writeHead(200,{'set-cookie':'unexpected=secret','content-type':'application/octet-stream'});
    if(req.method === 'POST') req.pipe(res); else res.end('ok');
  });
  up.on('upgrade',(req,sock) => {
    if(!cookies.includes(req.headers.cookie)) return sock.destroy();
    const accept = createHash('sha1').update(req.headers['sec-websocket-key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    sock.write(`HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ${accept}\r\nSet-Cookie: unsafe=value\r\n\r\n`); sock.on('error',()=>{}); sock.on('end',()=>sock.destroy()); sock.pipe(sock);
  });
  const upstreamOrigin=await listen(up), outer=http.createServer((req,res)=>proxy.http(req,res,active ? (req.headers['x-test-id'] || 'one') : null));
  outer.on('upgrade',(req,sock,head)=>proxy.upgrade(req,sock,head,req.headers['x-test-id'] || 'one'));
  const publicOrigin=await listen(outer), proxy=createProxy({upstreamOrigin,publicOrigin,getLaunchToken:()=> 'test'});
  t.after(()=>{ proxy.close(); outer.closeAllConnections(); up.closeAllConnections(); outer.close(); up.close(); });
  const call=(path='/',headers={},method='GET',body)=>new Promise((resolve,reject)=>{
    const r=http.request(publicOrigin,{path,headers,method,agent:false},res=>{const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>resolve({code:res.statusCode,headers:res.headers,body:Buffer.concat(chunks)}));}); r.on('error',reject);r.end(body);
  });
  const ws=(id)=>new Promise((resolve,reject)=>{const r=http.request(publicOrigin,{path:'/api/remote.mux',headers:{origin:publicOrigin,connection:'Upgrade',upgrade:'websocket','sec-websocket-key':'AAAAAAABAAAAAAABAAAAAA==','sec-websocket-version':'13','x-test-id':id}});r.on('error',reject);r.on('upgrade',(res,s)=>resolve([res,s]));r.on('response',res=>reject(new Error(String(res.statusCode))));r.end();});
  return {proxy,publicOrigin,upstreamOrigin,call,ws,getHeaders:()=>lastHeaders, mints:()=>mints, clear:()=>{active=false;}};
}

// Installed package intentionally does not export its private BrowserAuth class. Import the shipped
// TypeScript from that exact installation, compiling only the two source modules in memory. No DSH
// process, credential provider, token file, or user profile is used in this integration test.
test('installed DSH BrowserAuth accepts the real per-authority v1 exchange', {skip: !process.env.DSH_INSTALL_DIR && 'requires installed DSH source'}, async t => {
  const require = createRequire(resolve(process.env.DSH_INSTALL_DIR,'package.json'));
  const src = pathToFileURL(require.resolve('@deepseek-ai/dsh-client-connection/src/browser-auth.ts')).href;
  const allowed = new Set([src, new URL('./connect-protocol.ts',src).href]);
  const hook = registerHooks({load(url,ctx,next){
    if (!allowed.has(url)) return next(url,ctx);
    return {format:'module',shortCircuit:true,source:stripTypeScriptTypes(readFileSync(new URL(url),'utf8'),{mode:'transform',sourceUrl:url})};
  }});
  let BrowserAuth; try { ({BrowserAuth} = await import(src)); } finally { hook.deregister(); }
  const auth = await BrowserAuth.create({}, {modifyRecord:(_,fn)=>fn(undefined)},1);
  let count = 0;
  const native = http.createServer((req,res)=>{
    if (!auth.authorizeIndex(req,res)) {count++;return;}
    assert.equal(req.headers.cookie.includes('outside'),false);
    res.end('native admitted');
  });
  const upstreamOrigin = await listen(native);
  const outer = http.createServer((req,res)=>proxy.http(req,res,'one'));
  const publicOrigin = await listen(outer);
  const proxy = createProxy({upstreamOrigin,publicOrigin,getLaunchToken:()=>new URL(auth.authenticatedUrl(upstreamOrigin)).searchParams.get('token')});
  t.after(()=>{proxy.close(); outer.closeAllConnections(); native.closeAllConnections(); outer.close(); native.close();});
  for(let i=0;i<2;i++){
    const r = await fetch(publicOrigin,{headers:{cookie:'outside=not-native'}});
    assert.equal(r.status,200);assert.equal(await r.text(),'native admitted');assert.equal(r.headers.get('set-cookie'),null);
    assert.equal(r.headers.get('referrer-policy'),'same-origin');
  }
  assert.equal(count,1);
});

test('device session gates browser cookie minting; native and forwarded credentials never cross boundary',async t=> {
  const f=await setup(t);
  const h={origin:f.publicOrigin,cookie:'dsh-auth-client=injected',authorization:'Bearer ignore','x-forwarded-for':'untrusted', forwarded:'for=untrusted'};
  const raw=Buffer.from([0,255,13,10,65]);
  const r=await f.call('/api',h,'POST',raw);
  assert.equal(r.code,200);assert.deepEqual(r.body,raw);assert.equal(r.headers['set-cookie'],undefined);
  const seen=f.getHeaders();assert.equal(seen.host,new URL(f.upstreamOrigin).host);assert.equal(seen.origin,f.upstreamOrigin);assert.match(seen.cookie,/=v1.device1.sign$/);
  assert.equal(seen.authorization,undefined);assert.equal(seen.forwarded,undefined);assert.equal(seen['x-forwarded-for'],undefined);
  await Promise.all([f.call(),f.call(),f.call('/',{'x-test-id':'two'}),f.call('/',{'x-test-id':'two'})]);assert.equal(f.mints(),2);
  assert.equal((await f.call('/redirect')).code,502); f.clear(); assert.equal((await f.call()).code,401);
});
test('external launch-token paths, ambiguous paths, Host and Origin are rejected before exchange',async t=>{
  const f=await setup(t);
  for(const path of ['/connect','/connect?interactions=none','/%63onnect','/?%74oken=x','/x?toKen=y','//external.com','/a/%2e%2e/connect','/%252Fconnect','/x%2fconnect','http://outside.test/index']) assert.ok([400,403].includes((await f.call(path)).code),path);
  assert.equal((await f.call('/',{host:'not-this-host'})).code,403); assert.equal((await f.call('/',{origin:'http://wrong'})).code,403);assert.equal((await f.call('/',{'sec-fetch-site':'cross-site'})).code,403);
  assert.equal((await f.call('/',{},'POST')).code,403); assert.equal(f.mints(),0);
});
test('reject a request revoked while its server-side credential exchange is pending', async t=>{
  let release, started; const pending=new Promise(resolve=>{release=resolve;}), ready=new Promise(resolve=>{started=resolve;});
  let hits=0; const native=http.createServer((req,res)=>{hits++;res.writeHead(500);res.end();});
  const upstreamOrigin=await listen(native), outer=http.createServer((req,res)=>proxy.http(req,res,'one')), publicOrigin=await listen(outer);
  const proxy=createProxy({upstreamOrigin,publicOrigin,getLaunchToken:()=>{started();return pending;}});
  t.after(()=>{proxy.close();outer.closeAllConnections();native.closeAllConnections();outer.close();native.close();});
  const response=fetch(publicOrigin);await ready;proxy.revoke('one');release('ephemeral');
  assert.notEqual((await response).status,200); assert.equal(hits,0);
});

test('multiple native browser mux sockets work; revoke one device without interrupting another', {timeout:5000},async t=>{
  const f=await setup(t), [[res,a],[,a2],[,b]]=await Promise.all([f.ws('one'),f.ws('one'),f.ws('two')]);
  for (const s of [a,a2,b]) {s.on('error',()=>{});s.resume();t.after(()=>s.destroy());}
  assert.equal(res.headers['set-cookie'],undefined);assert.equal(f.mints(),2);
  const closing=Promise.all([once(a,'close'),once(a2,'close')]);f.proxy.revoke('one');await closing;
  const echo=once(b,'data');b.write(Buffer.from([0x81,0x02,0x6f,0x6b]));assert.deepEqual((await echo)[0],Buffer.from([0x81,0x02,0x6f,0x6b]));
});
