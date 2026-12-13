import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createRoutes } from './routes.mjs';
import { createProxy } from './proxy.mjs';

import { createRequire, registerHooks, stripTypeScriptTypes } from 'node:module';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

async function listen(server, port=0, host='127.0.0.1') { server.listen(port,host); await once(server,'listening'); return `http://${host}:${server.address().port}`; }
async function setup(t, {host='127.0.0.1', nativePort=0, gatewayPort=0,routes,getLaunchToken=()=> 'test',verify}={}) {
  let mints = 0, cookies = [], lastHeaders, lastUrl, active = true;
  const up = http.createServer((req,res) => {
    if (req.url === '/?token=test') {
      const name = 'dsh-auth-'+createHash('sha256').update(req.headers.host).digest('base64url');
      const pair = `${name}=v1.device${++mints}.sign`; cookies.push(pair);
      res.writeHead(303,{location:'./','set-cookie':pair+'; HttpOnly'}); return res.end();
    }
    lastHeaders = req.headers; lastUrl = req.url;
    if (!cookies.includes(req.headers.cookie)) { res.writeHead(401); return res.end(); }
    if(verify)return verify(req,res);
    if(req.url === '/redirect') res.writeHead(303,{location:'/?token=test'});
    else res.writeHead(200,{'set-cookie':'unexpected=secret','content-type':'application/octet-stream'});
    if(req.method === 'POST') req.pipe(res); else res.end('ok');
  });
  up.on('upgrade',(req,sock) => {
    if(!cookies.includes(req.headers.cookie)) return sock.destroy();
    const accept = createHash('sha1').update(req.headers['sec-websocket-key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    sock.write(`HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: ${accept}\r\nSet-Cookie: unsafe=value\r\n\r\n`); sock.on('error',()=>{}); sock.on('end',()=>sock.destroy()); sock.pipe(sock);
  });
  const outer=http.createServer((req,res)=>proxy.http(req,res,active ? (req.headers['x-test-id'] || 'one') : null));
  outer.on('upgrade',(req,sock,head)=>proxy.upgrade(req,sock,head,req.headers['x-test-id'] || 'one'));
  let proxy;
  t.after(()=>{ proxy?.close(); outer.closeAllConnections(); up.closeAllConnections(); outer.close(); up.close(); });
  const upstreamOrigin=await listen(up,nativePort,host), publicOrigin=await listen(outer,gatewayPort,host);
  proxy=createProxy({upstreamOrigin,publicOrigin,getLaunchToken,routes});
  const call=(path='/',headers={},method='GET',body)=>new Promise((resolve,reject)=>{
    const r=http.request(publicOrigin,{path,headers,method,agent:false},res=>{const chunks=[];res.on('data',c=>chunks.push(c));res.on('end',()=>resolve({code:res.statusCode,headers:res.headers,body:Buffer.concat(chunks)}));}); r.on('error',reject);r.end(body);
  });
  const ws=(id)=>new Promise((resolve,reject)=>{const r=http.request(publicOrigin,{path:'/api/remote.mux',headers:{origin:publicOrigin,connection:'Upgrade',upgrade:'websocket','sec-websocket-key':'AAAAAAABAAAAAAABAAAAAA==','sec-websocket-version':'13','x-test-id':id}});r.on('error',reject);r.on('upgrade',(res,s)=>resolve([res,s]));r.on('response',res=>reject(new Error(String(res.statusCode))));r.end();});
  return {proxy,publicOrigin,upstreamOrigin,call,ws,getHeaders:()=>lastHeaders, getUrl:()=>lastUrl, mints:()=>mints, clear:()=>{active=false;}};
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
for (const [route, marker, otherMarker] of [
  ['settings','x-auto-memory-settings','x-auto-memory-task'],
  ['tasks','x-auto-memory-task','x-auto-memory-settings'],
]) test(`auto-memory ${route} marker crosses authorities only for an admitted canonical POST`, async t => {
  // Keep normal CI parallel-safe; opt in to the deployment port pair on a separate loopback IP.
  const f = await setup(t, process.env.DSH_TEST_GATEWAY_PORT_PAIR === '1'
    ? {host:'127.0.0.2', gatewayPort:7892, nativePort:7891} : {});
  const path = `/api/auto-memory/${route}`;
  const headers = {origin:f.publicOrigin, [marker]:'1', [otherMarker]:'1', 'content-type':'application/json'};
  const body = route === 'settings' ? '{"enabled":false}' : '{"sessionId":"test"}';
  for (const [change, status] of [
    [{origin:undefined},403], [{origin:'null'},403], [{origin:f.upstreamOrigin},403],
    [{origin:f.publicOrigin+'/'},403], [{origin:[f.publicOrigin,f.publicOrigin]},400],
    ...['same-site','cross-site','none','invalid','same-origin, same-site'].map(site=>[{'sec-fetch-site':site},403]),
    [{'sec-fetch-site':['same-origin','same-origin']},400], [{[marker]:['1','1']},400],
  ]) {
    const input = {...headers,...change}; if (input.origin === undefined) delete input.origin;
    assert.equal((await f.call(path,input,'POST',body)).code,status);
  }
  assert.equal(f.mints(),0); assert.equal(f.getHeaders(),undefined);
  for (const metadata of [{},{'sec-fetch-site':'same-origin'}]) {
    const result = await f.call(path,{...headers,...metadata},'POST',body);
    assert.equal(result.code,200); assert.equal(result.body.toString(),body);
    const seen = f.getHeaders(); assert.equal(seen[marker],'1'); assert.equal(seen[otherMarker],undefined); assert.equal(seen.origin,f.upstreamOrigin);
    assert.equal(seen.host,new URL(f.upstreamOrigin).host); assert.match(seen.cookie,/=v1.device1.sign$/);
  }
  for (const [url,h,method] of [
    [path,{origin:f.publicOrigin},'POST'], [path,{...headers,[marker]:'0'},'POST'],
    [path,{...headers,[marker]:'1, 1'},'POST'], [path,headers,'GET'], [path,headers,'HEAD'],
    [path,{origin:f.publicOrigin,[otherMarker]:'1'},'POST'],
    ...['/api/other',path+'/',path+'?a=1',`/api/%61uto-memory/${route}`].map(p=>[p,headers,'POST']),
  ]) {
    assert.equal((await f.call(url,h,method)).code,200); assert.equal(f.getHeaders()[marker],undefined);
  }
  if (route === 'tasks') {
    const list = path+'?sessionId=test%2Fsession';
    for (const h of [{},headers]) {
      assert.equal((await f.call(list,h)).code,200); assert.equal(f.getUrl(),list);
      assert.equal(f.getHeaders()[marker],undefined); assert.equal(f.getHeaders()[otherMarker],undefined);
    }
  }
  const last = f.getHeaders(); f.clear();
  assert.equal((await f.call(path,headers,'POST',body)).code,401); assert.equal(f.getHeaders(),last);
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

for(const [ns,suffix] of [['auto-memory','center'],['auto-memory','dream'],['request-repair','preview']]) {
  test(`${ns}/${suffix}: declared marker reaches native route only while registered`,async t=>{
    const path=`/api/${ns}/${suffix}`,marker=`x-${ns}-${suffix}`,routes=createRoutes();
    const f=await setup(t,{routes,verify(req,res){
      res.writeHead(req.headers[marker]==='1' && req.headers.origin===f.upstreamOrigin?200:403);req.pipe(res);
    }});
    const headers={origin:f.publicOrigin,'sec-fetch-site':'same-origin',[marker]:'1','x-extra':'1','content-type':'application/json'};
    const send=(p=path,h=headers)=>f.call(p,h,'POST','{}');
    assert.equal((await send()).code,403);
    assert.equal(routes.snapshot().unregistered,1);
    const off=routes.register(`dsh-plugin-${ns}`,[{method:'POST',path,marker}]);
    assert.equal((await send()).code,200);assert.equal(f.getHeaders()['x-extra'],undefined);
    assert.equal((await send(path+'?x=1')).code,403);
    assert.equal((await send(path,{...headers,[marker]:'0'})).code,403);
    assert.equal((await send(path,{...headers,[marker]:['1','1']})).code,400);
    assert.equal((await send(path,{...headers,'sec-fetch-site':'same-site'})).code,403);
    assert.equal(routes.get(path).forwarded,1);assert.equal(routes.get(path).rejected,3);
    off();assert.equal((await send()).code,403);
    assert.ok(!JSON.stringify(routes.snapshot()).includes('?x=1'));
  });
}

test('unload during credential mint cannot forward an unvalidated replacement',async t=>{
  const routes=createRoutes(),path='/api/auto-memory/center',marker='x-auto-memory-center';
  const register=()=>routes.register('dsh-plugin-auto-memory',[{method:'POST',path,marker}]);
  const off=register();const gate=Promise.withResolvers(),started=Promise.withResolvers();
  const f=await setup(t,{routes,getLaunchToken:()=>{started.resolve();return gate.promise;}});
  const request=f.call(path,{origin:f.publicOrigin,[marker]:'1'},'POST','{}');
  await started.promise;off();register();gate.resolve('test');
  assert.equal((await request).code,409);assert.equal(f.getHeaders(),undefined);
});
