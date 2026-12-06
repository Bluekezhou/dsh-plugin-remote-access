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
const password='correct horse battery staple',ip='192.0.2.5',bot={appId:'test',appSecret:'example',openId:'ou_private'};
function fixture(t){const dir=mkdtempSync(join(tmpdir(),'vpn-auth-test-'));const x={time:1770000000000,messages:[]};x.opts={stateDir:dir,now:()=>x.time,sendFeishuMessage:async(...args)=>{x.messages.push(args);}};const a=openAuth(x.opts);x.a=a;x.begin=()=>a.beginLogin({password,ip});x.finish=(c,m,code,other={})=>a.finishLogin({challenge:c.challenge,method:m,ip,code,...other});x.bind=async()=>{await a.setPassword(password);await a.startFeishu(bot);a.confirmFeishu(x.messages.at(-1)[1]);};t.after(()=>{a.close();if(realpathSync(dir)===join(realpathSync(tmpdir()),dir.split('/').pop())&&dir.split('/').pop().startsWith('vpn-auth-test-'))rmSync(dir,{recursive:true,force:true});});return x;}
function dynamic(secret,time){const bits=[...secret].map(c=>'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5,'0')).join('');const key=Buffer.from(bits.match(/.{8}/g).map(b=>parseInt(b,2)));const index=Buffer.alloc(8);index.writeBigUInt64BE(BigInt(Math.floor(time/30000)));const mac=createHmac('sha1',key).update(index).digest();return String((mac.readUInt32BE(mac[19]&15)&0x7fffffff)%1000000).padStart(6,'0');}
test('TOTP must be confirmed; accepted steps cannot be replayed across challenges',async t=>{const x=fixture(t),a=x.a;await a.setPassword(password);const {secret}=a.startTotp();assert.throws(()=>a.confirmTotp('wrong'));await assert.rejects(x.begin(),{code:'not_configured'});a.confirmTotp(dynamic(secret,x.time));const c=await x.begin();assert.throws(()=>x.finish(c,'totp',dynamic(secret,x.time)),{code:'invalid_code'});x.time+=30000;const code=dynamic(secret,x.time);assert.ok(a.session(x.finish(c,'totp',code).token));const c2=await x.begin();assert.throws(()=>x.finish(c2,'totp',code),{code:'invalid_code'});});
test('Feishu direct-message binding, resend, expiration, separate devices and cross-process revocation',async t=>{const x=fixture(t),a=x.a;await a.setPassword(password);await a.startFeishu(bot);assert.deepEqual(a.status().methods,[]);assert.throws(()=>a.confirmFeishu('invalid'));a.confirmFeishu(x.messages.at(-1)[1]);const c=await x.begin();await a.sendFeishu({...c,ip,openId:'ou_other'});assert.deepEqual(x.messages.at(-1)[0],bot);await assert.rejects(a.sendFeishu({...c,ip}),{code:'rate_limited'});const old=x.messages.at(-1)[1];x.time+=31000;await a.sendFeishu({...c,ip});const code=x.messages.at(-1)[1];if(old!==code)assert.throws(()=>x.finish(c,'feishu',old));assert.throws(()=>x.finish(c,'feishu',code,{ip:'other'}));const s=x.finish(c,'feishu',code,{remember:true,label:'phone'});assert.equal(s.expiresAt-x.time,7*86400000);assert.throws(()=>x.finish(c,'feishu',code));const other=openAuth(x.opts);try{assert.equal(other.session(s.token).label,'phone');assert.equal(other.listDevices().length,1);assert.equal(statSync(join(x.opts.stateDir,'auth.sqlite')).mode&0o777,0o600);other.revokeDevice(s.id);assert.equal(a.session(s.token),null);}finally{other.close();}x.time+=31000;const c2=await x.begin();await a.sendFeishu({...c2,ip});x.time+=181000;assert.throws(()=>x.finish(c2,'feishu',x.messages.at(-1)[1]));});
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

// sendBot is the one Feishu path the fixtures mock away: tell credentials Feishu
// rejected, an unreachable API and a refused message apart, with Feishu's reason.
test('real sendBot distinguishes rejected credentials, unreachable Feishu and a refused message, then binds on success',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'vpn-auth-test-'));const a=openAuth({stateDir:dir,now:()=>1770000000000});
  t.after(()=>{a.close();rmSync(dir,{recursive:true,force:true});});
  const real=globalThis.fetch,calls=[],config={appId:'cli_test',appSecret:'s3cret',openId:'ou_private'};
  const json=value=>new Response(JSON.stringify(value),{status:200});
  const reply=token=>async(url,init)=>{calls.push([String(url).split('/open-apis/')[1],JSON.parse(init.body)]);return json(String(url).includes('tenant_access_token')?token:{code:230027,msg:'open_id invalid'});};
  try{
    globalThis.fetch=async()=>{throw new TypeError('fetch failed')};
    await assert.rejects(a.startFeishu(config),{code:'feishu_unavailable'});
    globalThis.fetch=async()=>new Response('<html>bad gateway</html>',{status:502});
    await assert.rejects(a.startFeishu(config),{code:'feishu_unavailable'});
    globalThis.fetch=reply({code:10014,msg:'app secret invalid'});
    await assert.rejects(a.startFeishu(config),e=>e.code==='feishu_credentials_rejected'&&e.detail==='app secret invalid');
    globalThis.fetch=reply({code:0,tenant_access_token:'tok'});
    await assert.rejects(a.startFeishu(config),e=>e.code==='feishu_message_rejected'&&e.detail==='open_id invalid');
    assert.deepEqual(calls.map(c=>c[0]),['auth/v3/tenant_access_token/internal','auth/v3/tenant_access_token/internal','im/v1/messages?receive_id_type=open_id']);
    assert.deepEqual(calls[0][1],{app_id:'cli_test',app_secret:'s3cret'});assert.equal(calls[2][1].receive_id,'ou_private');
    let sent;globalThis.fetch=async(url,init)=>{if(String(url).includes('tenant_access_token'))return json({code:0,tenant_access_token:'tok'});sent=JSON.parse(JSON.parse(init.body).content).text;return json({code:0,data:{message_id:'om_x'}});};
    await a.startFeishu(config);assert.match(sent,/DSH 绑定飞书验证码：\d{6}（3 分钟有效）/);
    assert.deepEqual(a.status().methods,[]);a.confirmFeishu(sent.match(/\d{6}/)[0]);assert.deepEqual(a.status().methods,['feishu']);
  }finally{globalThis.fetch=real;}
});
