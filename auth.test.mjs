import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, rmSync, statSync } from 'node:fs';
import { tmpdir, homedir } from 'node:os';
import { join } from 'node:path';
import { createHmac } from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { openAuth, defaultStateDir } from './auth.mjs';
const password='correct horse battery staple',ip='192.0.2.5';
// Stand-in for the dsh-plugin-feishu-bot service: same method contract, records what it sends.
function fakeBot(x){let fp='fp1';const pending=new Map();let n=0;return {
  status:()=>({state:'ok',appId:'cli_bot',fingerprint:fp}),rebind(){fp='fp'+(++n+1);},
  async beginVerification({label}){const code=String(100000+(++n));const nonce='nonce'+n;pending.set(nonce,code);x.messages.push(['verify',code,label]);return {nonce,expiresAt:x.time+180000,fingerprint:fp};},
  verify(nonce,code){if(pending.get(nonce)!==code)return null;pending.delete(nonce);return {fingerprint:fp,appId:'cli_bot',openId:'ou_private'};},
  async sendOwnerText(text,uuid,{expectFingerprint}={}){if(expectFingerprint!==fp)throw Object.assign(Error('binding_changed'),{code:'binding_changed'});x.messages.push(['login',text.match(/\d{6}/)[0],uuid]);}};}
function fixture(t){const dir=mkdtempSync(join(tmpdir(),'vpn-auth-test-'));const x={time:1770000000000,messages:[],legacy:[]};x.bot=fakeBot(x);x.opts={stateDir:dir,now:()=>x.time,sendFeishuMessage:async(...args)=>{x.legacy.push(args);},feishuBot:()=>x.bot};const a=openAuth(x.opts);x.a=a;x.begin=()=>a.beginLogin({password,ip});x.finish=(c,m,code,other={})=>a.finishLogin({challenge:c.challenge,method:m,ip,code,...other});x.bind=async()=>{await a.setPassword(password);const {nonce}=await a.startBotFeishu();a.confirmBotFeishu(nonce,x.messages.at(-1)[1]);};t.after(()=>{a.close();if(realpathSync(dir)===join(realpathSync(tmpdir()),dir.split('/').pop())&&dir.split('/').pop().startsWith('vpn-auth-test-'))rmSync(dir,{recursive:true,force:true});});return x;}
function dynamic(secret,time){const bits=[...secret].map(c=>'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5,'0')).join('');const key=Buffer.from(bits.match(/.{8}/g).map(b=>parseInt(b,2)));const index=Buffer.alloc(8);index.writeBigUInt64BE(BigInt(Math.floor(time/30000)));const mac=createHmac('sha1',key).update(index).digest();return String((mac.readUInt32BE(mac[19]&15)&0x7fffffff)%1000000).padStart(6,'0');}
test('TOTP must be confirmed; accepted steps cannot be replayed across challenges',async t=>{const x=fixture(t),a=x.a;await a.setPassword(password);const {secret}=a.startTotp();assert.throws(()=>a.confirmTotp('wrong'));await assert.rejects(x.begin(),{code:'not_configured'});a.confirmTotp(dynamic(secret,x.time));const c=await x.begin();assert.throws(()=>x.finish(c,'totp',dynamic(secret,x.time)),{code:'invalid_code'});x.time+=30000;const code=dynamic(secret,x.time);assert.ok(a.session(x.finish(c,'totp',code).token));const c2=await x.begin();assert.throws(()=>x.finish(c2,'totp',code),{code:'invalid_code'});});
test('Feishu factor through the bot: verified binding, resend, expiry, devices and cross-process revocation',async t=>{const x=fixture(t),a=x.a;await a.setPassword(password);const {nonce}=await a.startBotFeishu();assert.equal(x.messages.at(-1)[2],'远程登录绑定');assert.deepEqual(a.status().methods,[]);assert.throws(()=>a.confirmBotFeishu(nonce,'invalid'),{code:'invalid_code'});a.confirmBotFeishu(nonce,x.messages.at(-1)[1]);assert.deepEqual(a.status().feishu,{via:'feishu-bot',appId:'cli_bot',stale:false});
  const row=new DatabaseSync(join(x.opts.stateDir,'auth.sqlite'));try{assert.ok(!row.prepare("SELECT v FROM cfg WHERE k='feishu'").get().v.includes('Secret'));assert.equal(JSON.parse(row.prepare("SELECT v FROM cfg WHERE k='feishu'").get().v).appSecret,undefined);}finally{row.close();}
  const c=await x.begin();await a.sendFeishu({...c,ip});assert.equal(x.messages.at(-1)[0],'login');await assert.rejects(a.sendFeishu({...c,ip}),{code:'rate_limited'});const old=x.messages.at(-1)[1];x.time+=31000;await a.sendFeishu({...c,ip});const code=x.messages.at(-1)[1];if(old!==code)assert.throws(()=>x.finish(c,'feishu',old));assert.throws(()=>x.finish(c,'feishu',code,{ip:'other'}));const s=x.finish(c,'feishu',code,{remember:true,label:'phone'});assert.equal(s.expiresAt-x.time,7*86400000);assert.throws(()=>x.finish(c,'feishu',code));const other=openAuth(x.opts);try{assert.equal(other.session(s.token).label,'phone');assert.equal(other.listDevices().length,1);assert.equal(statSync(join(x.opts.stateDir,'auth.sqlite')).mode&0o777,0o600);other.revokeDevice(s.id);assert.equal(a.session(s.token),null);}finally{other.close();}x.time+=31000;const c2=await x.begin();await a.sendFeishu({...c2,ip});x.time+=181000;assert.throws(()=>x.finish(c2,'feishu',x.messages.at(-1)[1]));assert.equal(x.legacy.length,0);});
test('a replaced bot never receives the login code; legacy factors keep their own sender',async t=>{const x=fixture(t),a=x.a;await x.bind();x.bot.rebind();assert.equal(a.status().feishu.stale,true);const c=await x.begin();const before=x.messages.length;await assert.rejects(a.sendFeishu({...c,ip}),{code:'feishu_binding_changed',status:409});assert.equal(x.messages.length,before);
  const unplugged=openAuth({...x.opts,feishuBot:()=>undefined});try{x.time+=31000;await assert.rejects(unplugged.sendFeishu({...c,ip}),{code:'feishu_bot_unavailable'});await assert.rejects(unplugged.startBotFeishu(),{code:'feishu_bot_unavailable'});}finally{unplugged.close();}
  const db=new DatabaseSync(join(x.opts.stateDir,'auth.sqlite'));try{db.prepare("UPDATE cfg SET v=? WHERE k='feishu'").run(JSON.stringify({appId:'cli_old',appSecret:'legacy',openId:'ou_old',revision:'r'}));}finally{db.close();}
  assert.deepEqual(a.status().feishu,{via:'legacy',appId:'cli_old'});x.time+=31000;await a.sendFeishu({...c,ip});assert.deepEqual(x.legacy.at(-1)[0],{appId:'cli_old',appSecret:'legacy',openId:'ou_old'});assert.equal(x.legacy.at(-1)[2],'login');
  const {nonce}=await a.startBotFeishu();a.confirmBotFeishu(nonce,x.messages.at(-1)[1]);assert.equal(a.status().feishu.via,'feishu-bot');});
test('recovery single use, challenge retry budget, rotation revokes existing devices and challenges',async t=>{const x=fixture(t),a=x.a;await x.bind();const [code,code2]=a.makeRecoveryCodes();const s=x.finish(await x.begin(),'recovery',code);const c=await x.begin();for(let i=0;i<5;i++)assert.throws(()=>x.finish(c,'recovery',code),{code:'invalid_code'});assert.throws(()=>x.finish(c,'recovery',code2),{code:'invalid_challenge'});const pending=await x.begin();await a.setPassword(password+'2');assert.equal(a.session(s.token),null);assert.throws(()=>x.finish(pending,'recovery',code2));});
test('independent devices, expiry and global revocation',async t=>{const x=fixture(t);await x.bind();const [a,b,c]=x.a.makeRecoveryCodes();const phone=x.finish(await x.begin(),'recovery',a);const desktop=x.finish(await x.begin(),'recovery',b,{remember:true});assert.equal(x.a.listDevices().length,2);assert.ok(x.a.revokeDevice(phone.id));assert.equal(x.a.session(phone.token),null);assert.ok(x.a.session(desktop.token));const short=x.finish(await x.begin(),'recovery',c);x.time+=12*3600000;assert.equal(x.a.session(short.token),null);assert.ok(x.a.session(desktop.token));x.a.revokeAll();assert.deepEqual(x.a.listDevices(),[]);});
test('legacy device migration preserves sessions; lastSeen is throttled; cap does not consume recovery',async t=>{const x=fixture(t);await x.bind();const [a,b]=x.a.makeRecoveryCodes();const s=x.finish(await x.begin(),'recovery',a);const db=new DatabaseSync(join(x.opts.stateDir,'auth.sqlite'));try{db.exec('ALTER TABLE devices DROP COLUMN lastSeenAt');const migrated=openAuth(x.opts);try{assert.equal(migrated.session(s.token).lastSeenAt,x.time);x.time+=59999;assert.equal(migrated.session(s.token).lastSeenAt,x.time-59999);x.time++;assert.equal(migrated.session(s.token).lastSeenAt,x.time);const insert=db.prepare('INSERT INTO devices(k,id,label,createdAt,expiresAt,lastSeenAt) VALUES(?,?,?,?,?,?)');for(let i=0;i<31;i++)insert.run('key'+i,'id'+i,'existing',x.time,x.time+600000,x.time);const c=await x.begin();assert.throws(()=>x.finish(c,'recovery',b),{code:'device_limit',status:409});assert.ok(x.a.revokeDevice('id0'));assert.ok(x.finish(c,'recovery',b).token);assert.equal(x.a.listDevices().length,32);}finally{migrated.close();}}finally{db.close();}});
test('CLI refuses to print TOTP enrollment or recovery secrets to pipes',t=>{const x=fixture(t);for(const cmd of ['totp-bind','recovery','feishu-bind']){const r=spawnSync(process.execPath,[fileURLToPath(new URL('./cli.mjs',import.meta.url)),cmd],{encoding:'utf8',env:{...process.env,DSH_REMOTE_ACCESS_DIR:x.opts.stateDir}});assert.equal(r.status,1);assert.equal(r.stdout,'');}});
test('state directory defaults to ~/.dsh/remote-access; DSH_REMOTE_ACCESS_DIR beats the legacy DSH_VPN_LOGIN_DIR',t=>{
  const keys=['DSH_REMOTE_ACCESS_DIR','DSH_VPN_LOGIN_DIR'],saved=Object.fromEntries(keys.map(k=>[k,process.env[k]]));
  t.after(()=>{for(const k of keys) saved[k]===undefined?delete process.env[k]:process.env[k]=saved[k];});
  for(const k of keys)delete process.env[k];
  assert.equal(defaultStateDir(),join(homedir(),'.dsh','remote-access'));
  process.env.DSH_VPN_LOGIN_DIR='/legacy/vpn-login';assert.equal(defaultStateDir(),'/legacy/vpn-login');
  process.env.DSH_REMOTE_ACCESS_DIR='/new/remote-access';assert.equal(defaultStateDir(),'/new/remote-access');
});
test('password limit persists across handles and clears after window',async t=>{const x=fixture(t);await x.bind();for(let i=0;i<10;i++)await assert.rejects(x.a.beginLogin({password:'incorrect',ip}),{code:'invalid_credentials'});const other=openAuth(x.opts);try{await assert.rejects(other.beginLogin({password,ip}),{code:'rate_limited'});}finally{other.close();}x.time+=60001;assert.ok((await x.begin()).challenge);});

// sendBot is the legacy path (a factor bound before dsh-plugin-feishu-bot): tell credentials Feishu
// rejected, an unreachable API and a refused message apart, with Feishu's reason.
test('legacy sendBot distinguishes rejected credentials, unreachable Feishu and a refused message',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'vpn-auth-test-'));let time=1770000000000;const a=openAuth({stateDir:dir,now:()=>time});
  t.after(()=>{a.close();rmSync(dir,{recursive:true,force:true});});
  const db=new DatabaseSync(join(dir,'auth.sqlite'));try{db.prepare('INSERT OR REPLACE INTO cfg VALUES(?,?)').run('feishu',JSON.stringify({appId:'cli_test',appSecret:'s3cret',openId:'ou_private',revision:'r'}));}finally{db.close();}
  await a.setPassword(password);
  const real=globalThis.fetch,calls=[];
  const json=value=>new Response(JSON.stringify(value),{status:200});
  const reply=token=>async(url,init)=>{calls.push([String(url).split('/open-apis/')[1],JSON.parse(init.body)]);return json(String(url).includes('tenant_access_token')?token:{code:230027,msg:'open_id invalid'});};
  const send=async()=>{time+=31000;const c=await a.beginLogin({password,ip});return a.sendFeishu({...c,ip});};
  try{
    globalThis.fetch=async()=>{throw new TypeError('fetch failed')};
    await assert.rejects(send(),{code:'feishu_unavailable'});
    globalThis.fetch=async()=>new Response('<html>bad gateway</html>',{status:502});
    await assert.rejects(send(),{code:'feishu_unavailable'});
    globalThis.fetch=reply({code:10014,msg:'app secret invalid'});
    await assert.rejects(send(),e=>e.code==='feishu_credentials_rejected'&&e.detail==='app secret invalid');
    globalThis.fetch=reply({code:0,tenant_access_token:'tok'});
    await assert.rejects(send(),e=>e.code==='feishu_message_rejected'&&e.detail==='open_id invalid');
    assert.deepEqual(calls.map(c=>c[0]),['auth/v3/tenant_access_token/internal','auth/v3/tenant_access_token/internal','im/v1/messages?receive_id_type=open_id']);
    assert.deepEqual(calls[0][1],{app_id:'cli_test',app_secret:'s3cret'});assert.equal(calls[2][1].receive_id,'ou_private');
    let sent;globalThis.fetch=async(url,init)=>{if(String(url).includes('tenant_access_token'))return json({code:0,tenant_access_token:'tok'});sent=JSON.parse(JSON.parse(init.body).content).text;return json({code:0,data:{message_id:'om_x'}});};
    await send();assert.match(sent,/DSH 登录验证码：\d{6}（3 分钟有效）/);
  }finally{globalThis.fetch=real;}
});
test('a bot-verified factor without a fingerprint never sends',async t=>{const x=fixture(t),a=x.a;await x.bind();const db=new DatabaseSync(join(x.opts.stateDir,'auth.sqlite'));try{db.prepare("UPDATE cfg SET v=? WHERE k='feishu'").run(JSON.stringify({via:'feishu-bot',appId:'cli_bot',openId:'ou_private'}));}finally{db.close();}const c=await x.begin();const before=x.messages.length;await assert.rejects(a.sendFeishu({...c,ip}),{code:'feishu_binding_changed'});assert.equal(x.messages.length,before);});
