import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import { mkdtempSync, realpathSync,rmSync } from 'node:fs';
import { join,dirname,basename } from 'node:path';
import {tmpdir} from 'node:os';
import {createGateway} from './server.mjs';
import {listenerConfig} from './control.mjs';
import {openAuth} from './auth.mjs';

 test('gateway configuration is opt-in and only binds private IP literals',async()=>{
   for(const host of ['0.0.0.0','::','example.org','127.0.0.1','8.8.8.8','::ffff:0.0.0.0'])assert.throws(()=>listenerConfig(host));
   assert.equal(listenerConfig('fd42::1').publicOrigin,'http://[fd42::1]:7892');assert.throws(()=>listenerConfig('10.0.0.1','65536'));
   // The native bootstrap route always mounts; the public listener is opt-in.
 });
 test('actual HTTP forms and SQLite; password alone denied, origin enforced, device revocation isolated',async t=>{
   const root=realpathSync(tmpdir()),dir=mkdtempSync(join(root,'dsh-gateway-test-'));let delivered;
   let nonceCode;const bot={status:()=>({state:'ok',appId:'cli_fixture',fingerprint:'fp'}),async beginVerification(){nonceCode=String(Math.floor(100000+Math.random()*899999));delivered=nonceCode;return {nonce:'n',expiresAt:Date.now()+180000,fingerprint:'fp'};},verify:(n,c)=>n==='n'&&c===nonceCode?{fingerprint:'fp',appId:'cli_fixture',openId:'ou_self'}:null,async sendOwnerText(text,_u,{expectFingerprint}){assert.equal(expectFingerprint,'fp');delivered=text.match(/\d{6}/)[0];}};
   const auth=openAuth({stateDir:dir,feishuBot:()=>bot});const seen=new Set();const publicOrigin='http://127.0.0.1:17892';
   const gw=createGateway({auth,publicOrigin,proxy:{http(req,res,id){seen.add(id);res.end('DSH');},revoke(id){seen.delete(id);},close(){}}});
   t.after(()=>{gw.close();auth.close();if(dirname(realpathSync(dir))===root && basename(dir).startsWith('dsh-gateway-test-'))rmSync(dir,{recursive:true});});
   gw.server.listen(0,'127.0.0.1');await once(gw.server,'listening');const url='http://127.0.0.1:'+gw.server.address().port;
   const call=(path,{body,cookie='',origin=publicOrigin,headers={}}={})=>new Promise((resolve,reject)=>{const r=http.request(url+path,{method:body?'POST':'GET',headers:{host:new URL(publicOrigin).host,origin,cookie,...headers,'content-type':'application/x-www-form-urlencoded'}},async res=>{const chunks=[];for await (const b of res)chunks.push(b);resolve({status:res.statusCode,headers:{location:res.headers.location,getSetCookie:()=>res.headers['set-cookie']},text:()=>Buffer.concat(chunks).toString()});});r.on('error',reject);r.end(body?new URLSearchParams(body).toString():undefined);});
   await auth.setPassword('only-for-this-test');const {nonce}=await auth.startBotFeishu();auth.confirmBotFeishu(nonce,delivered);
   assert.equal((await call('/api')).status,401);assert.equal((await call('/_vpn/login',{body:{password:'only-for-this-test'},origin:'http://other.invalid'})).status,403);
   async function login(label,method,code){const r=await call('/_vpn/login',{body:{password:'only-for-this-test'}});assert.equal(r.status,200);const ch=r.headers.getSetCookie()[0].split(';')[0];assert.equal((await call('/api',{cookie:ch})).status,401);if(method==='feishu'){const sent=await call('/_vpn/send',{body:{},cookie:ch});assert.equal(sent.status,200);code=delivered;}
   const result=await call('/_vpn/verify',{body:{method,code,label,remember:'1'},cookie:ch});assert.equal(result.status,303);return result.headers.getSetCookie().find(x=>x.startsWith('dsh_vpn_sid=')).split(';')[0];}
   const phone=await login('phone','feishu'),laptop=await login('laptop','recovery',auth.makeRecoveryCodes()[0]);
   for(const [path,body] of [['/_vpn/login',undefined],['/_vpn/login',{}],['/_vpn/send',{}],['/_vpn/verify',{}]]) {
      const resumed=await call(path,{cookie:phone,body});assert.equal(resumed.status,303);assert.equal(resumed.headers.location,'/');
    }
    const landing=await call('/',{headers:{'sec-fetch-site':'cross-site','sec-fetch-mode':'navigate'}});
    assert.equal(landing.status,200);assert.match(landing.text(),/http-equiv="refresh" content="0;url=\/"/);assert.doesNotMatch(landing.text(),/<form/);
    assert.equal((await call('/_vpn/login')).status,200);
    for(const cookie of [phone,laptop])assert.equal(await (await call('/api',{cookie})).text(),'DSH');
   const id=auth.listDevices().find(x=>x.label==='phone').id;assert.equal((await call('/_vpn/revoke',{cookie:laptop,body:{id}})).status,303);
   assert.equal(seen.has(id),false);assert.equal((await call('/api',{cookie:phone})).status,401);assert.equal(await (await call('/api',{cookie:laptop})).text(),'DSH');
 });
