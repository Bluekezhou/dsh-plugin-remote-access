import {test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {once} from 'node:events';
import {mkdtempSync,realpathSync,rmSync} from 'node:fs';
import {join,basename,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {openAuth} from './auth.mjs';
import {createRoutes} from './routes.mjs';
import {createAdmin} from './admin.mjs';

import { createRequire } from 'node:module';
const load = createRequire(process.env.DSH_INSTALL_DIR + '/package.json');
const { apply: callback } = load('@deepseek-ai/dsh-host-authentication-token');
const owner = { id: 'login', principal: { kind: 'owner' }, interactions: 'answer', signal: new AbortController().signal,
  ctx: { fiber: { parent: { fiber: { runtime: { callback } } } } } };

 test('native-only wizard: unauthenticated/bootstrap, CSRF, factor proof, status redaction, consent',async t=>{
 const root=realpathSync(tmpdir()),dir=mkdtempSync(join(root,'dsh-wizard-'));let delivered,fp='fp1',botBound=true,n=0;const pending=new Map();
 // Stand-in for the dsh-plugin-feishu-bot service.
 const bot={status:()=>botBound?{state:'ok',appId:'cli_bot',openId:'ou_1…',fingerprint:fp}:{state:'unbound'},async beginVerification(){const code=String(200000+(++n)),nonce='n'+n;pending.set(nonce,code);delivered=code;return {nonce,expiresAt:Date.now()+180000,fingerprint:fp};},verify(nonce,code){if(pending.get(nonce)!==code)return null;pending.delete(nonce);return {fingerprint:fp,appId:'cli_bot',openId:'ou_owner_secret'};},async sendOwnerText(){}};
 const auth=openAuth({stateDir:dir,feishuBot:()=>bot});let enabled=false;
 const control={status:()=>({nativeRemote:true,running:enabled,...enabled?{publicOrigin:'http://10.0.0.2:7892'}:{}}),enable(input){assert.strictEqual(input.allowNativeRemote,true);enabled=true;},disable(){enabled=false;}};
 const ctx={get:()=>({lookup:p=>p===owner&&{}})};
 const routes=createRoutes();
  const handler=createAdmin({routes,auth,ctx,control,feishuBot:()=>bot,upstreamOrigin:'http://127.0.0.1:12345',listHosts:()=>[{host:'10.0.0.2',name:'tun0'}]});
 const s=http.createServer((req,res)=>{
   if(!req.headers.cookie){res.writeHead(401);return res.end();}
   return handler(req,res,req.headers.cookie==='browser'?owner:{...owner,ctx:{}});
 });s.listen(0,'127.0.0.1');await once(s,'listening');const origin='http://127.0.0.1:'+s.address().port;
 t.after(()=>{s.close();s.closeAllConnections();auth.close();if(dirname(realpathSync(dir))===root && basename(dir).startsWith('dsh-wizard-'))rmSync(dir,{recursive:true});});
 const call=(d,cookie='browser',o=origin)=>fetch(origin+'/_vpn-admin',{method:d?'POST':'GET',headers:{origin:o,cookie,'Content-Type':'application/json'},body:d?JSON.stringify(d):undefined});
 assert.equal((await call(null,'')).status,401);assert.equal((await call(null,'api')).status,403);assert.equal((await call({action:'password',password:'example-local-owner'},'browser','http://bad.invalid')).status,403);
 let out=await (await call()).json();assert.deepEqual(out.routes,routes.snapshot());assert.equal(out.passwordSet,false);assert.deepEqual(out.feishuBot,{state:'ok',appId:'cli_bot'});
 assert.equal((await call({action:'feishu-bot-start'})).status,409);
 let r=await call({action:'password',password:'example-local-owner'});assert.equal(r.status,200);assert.equal((await r.json()).passwordSet,true);
 r=await call({action:'totp-start'});out=await r.json();assert.match(out.extra.qr,/^data:image/);assert.ok(out.extra.secret.length>20);assert.equal((await (await call()).text()).includes(out.extra.secret),false);
 const start=async()=>(await (await call({action:'feishu-bot-start'})).json()).extra;
 const old=await start();assert.equal(old.phase,'confirm');await call({action:'feishu-cancel',bindingId:old.bindingId});assert.equal((await call({action:'feishu-confirm',bindingId:old.bindingId,code:delivered})).status,410);
 const {bindingId}=await start();assert.equal((await (await call()).json()).methods.includes('feishu'),false);
 assert.equal((await call({action:'feishu-confirm',code:delivered})).status,410);assert.equal((await call({action:'feishu-confirm',bindingId,code:'bad'})).status,401);out=await (await call({action:'feishu-confirm',bindingId,code:delivered})).json();assert.deepEqual(out.methods,['feishu']);assert.deepEqual(out.feishu,{via:'feishu-bot',appId:'cli_bot',stale:false});assert.equal((await call({action:'feishu-confirm',bindingId,code:delivered})).status,410);
 out=await (await call({action:'recovery'})).json();assert.equal(out.extra.codes.length,10);r=await call();assert.equal(r.headers.get('cache-control'),'no-store');const txt=await r.text();assert.equal(txt.includes(out.extra.codes[0]),false);assert.equal(txt.includes('ou_owner_secret'),false);
 out=await (await call({action:'enable',port:7892,host:'10.0.0.2',allowNativeRemote:true})).json();assert.deepEqual(out.routes,routes.snapshot());assert.equal(out.enabled,true);assert.deepEqual(out.interfaces,[{host:'10.0.0.2',name:'tun0'}]);assert.match(out.qr,/^data:image/);
 out=await (await call({action:'disable'})).json();assert.equal(out.enabled,false);
 fp='fp2';assert.equal((await (await call()).json()).feishu.stale,true);
 botBound=false;assert.deepEqual((await (await call()).json()).feishuBot,{state:'unbound'});
 });
