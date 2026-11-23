import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join, dirname, basename } from 'node:path';
import { mkdtempSync, realpathSync, readFileSync, writeFileSync, statSync, symlinkSync, rmSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { createControl, listenerConfig, listPrivateAddresses } from './control.mjs';
import { nativeTarget, createProxy } from './proxy.mjs';
const auth={status:()=>({passwordSet:true,methods:['totp']}),session:()=>null};
const addr=listPrivateAddresses()[0]?.host;
const origin=(ip,port)=>`http://${ip.includes(':')?'['+ip+']':ip}:${port}`;
function directory(t){const parent=realpathSync(tmpdir()),dir=mkdtempSync(join(parent,'dsh-gw-ctrl-'));t.after(()=>{const p=realpathSync(dir);if(dirname(p)===parent&&basename(p).startsWith('dsh-gw-ctrl-'))rmSync(p,{recursive:true});});return dir;}
async function bind(server,host='127.0.0.1'){const listening=once(server,'listening');server.listen(0,host);await listening;return server.address().port;}
async function close(server){const stopped=once(server,'close');server.close();server.closeAllConnections();await stopped;}
const call=(o,path,headers={})=>new Promise((resolve,reject)=>{const req=http.get(o+path,{headers,agent:false},res=>{res.resume();res.on('end',()=>resolve(res.statusCode));});req.on('error',reject);});

test('address discovery returns only concrete private interfaces; upstream cannot use DNS, unknown hosts or wildcards',()=>{
 for(const x of listPrivateAddresses()){assert.ok(x.name);assert.equal(listenerConfig(x.host).host,x.host);}
 for(const host of ['example.org','127.0.0.1','0.0.0.0','::','224.1.2.3','169.254.2.3'])assert.throws(()=>listenerConfig(host));
 for(const up of ['http://example.org','http://127.0.0.1/','http://127.1','http://0.0.0.0','http://[::]','http://[::ffff:127.0.0.1]','http://192.0.2.1','https://127.0.0.1'])assert.throws(()=>nativeTarget(up));
 assert.equal(nativeTarget('http://127.0.0.1:7891').nativeRemote,false);
});
test('corrupt or symlink persisted config fails closed; explicit disable repairs saved state',async t=>{
 const dir=directory(t),cfg=join(dir,'gateway.json');symlinkSync('no-user-file',cfg);
 const ctl=createControl({stateDir:dir,auth,upstreamOrigin:'http://127.0.0.1:7891',getLaunchToken:()=>null});t.after(()=>ctl.close());
 const first=await ctl.restore();assert.equal(first.running,false);assert.ok(first.lastError);await ctl.disable();assert.equal(statSync(cfg).mode&0o777,0o600);
 writeFileSync(cfg,'not-json');const second=await ctl.restore();assert.ok(second.lastError);assert.equal(second.running,false);
});
test('dynamic enable, independent native owner entry, bind conflict, atomic save/reload, explicit remote consent', {skip:!addr}, async t=>{
 const dir=directory(t),s=http.createServer((req,res)=>res.end('fixture'));const occupied=await bind(s,addr);t.after(()=>close(s));
 const other=http.createServer();const port=await bind(other,addr);await close(other);
 const conf={host:addr,port},opts={stateDir:dir,auth,upstreamOrigin:origin(addr,occupied),getLaunchToken:()=>null};
 const ctl=createControl(opts);t.after(()=>ctl.close());assert.equal(ctl.status().nativeRemote,true);
 await assert.rejects(ctl.enable(conf),{code:'native_remote_requires_confirmation'});
 const ok={...conf,allowNativeRemote:true};const bad=createControl({...opts,auth:{status:()=>({passwordSet:true,methods:['recovery']})}});await assert.rejects(bad.enable(ok),{code:'bind_password_and_factor_first'});await bad.close();
 const [a,b]=await Promise.all([ctl.enable(ok),ctl.enable(ok)]);assert.equal(a.publicOrigin,b.publicOrigin);assert.equal(await call(a.publicOrigin,'/api'),401);assert.equal(await call(opts.upstreamOrigin,'/'),200);
 const file=join(dir,'gateway.json');assert.equal(statSync(file).mode&0o777,0o600);assert.deepEqual(JSON.parse(readFileSync(file)),{version:1,enabled:true,host:addr,port,allowNativeRemote:true});
 await ctl.close();const second=createControl(opts);t.after(()=>second.close());assert.equal((await second.restore()).running,true);await second.disable();
 const blocked=http.createServer();const used=await bind(blocked,addr);t.after(()=>close(blocked));await assert.rejects(second.enable({...ok,port:used}),{code:'EADDRINUSE'});assert.equal(second.status().running,false);assert.equal(JSON.parse(readFileSync(file)).enabled,false);
 assert.equal((await second.restore(ok)).running,false);assert.equal(await call(opts.upstreamOrigin,'/'),200);
});
test('non-loopback Host uses a verified loopback source; decoded admin paths never reach it', {skip:!addr},async t=>{
 const requests=[];const native=http.createServer((req,res)=>{requests.push([req.socket.localAddress,req.socket.remoteAddress,req.url]);if(req.url==='/fixture')return res.end('ok');
   const name='dsh-auth-'+createHash('sha256').update(req.headers.host).digest('base64url');res.writeHead(303,{location:'./','set-cookie':`${name}=v1.fixture.sign; HttpOnly`});res.end();});const up=origin(addr,await bind(native,addr));t.after(()=>close(native));
 const smoke=http.createServer((req,res)=>proxy.http(req,res,'fixture'));const ext=origin('127.0.0.1',await bind(smoke));t.after(()=>close(smoke));
 const opts={upstreamOrigin:up,publicOrigin:ext,getLaunchToken:()=> 'test'};assert.throws(()=>createProxy(opts));const proxy=createProxy({...opts,allowNativeRemote:true});t.after(()=>proxy.close());
 for(const path of ['/_vpn-admin','/_vpn-admin/users','/%5fvpn-admin/settings'])assert.equal(await call(ext,path),403);assert.equal(requests.length,0);
 assert.equal(await call(ext,'/fixture'),200);assert.equal(requests.length,2);for(const [local,remote] of requests){assert.equal(local,addr);assert.equal(remote,addr.includes(':')?'::1':'127.0.0.1');}
});
