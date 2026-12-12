import { DatabaseSync } from 'node:sqlite';
import { randomBytes, randomInt, createHash, createHmac, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { mkdirSync, lstatSync, chmodSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

const kdf = promisify(scrypt), secret = () => randomBytes(32).toString('base64url');
const hash = s => createHash('sha256').update(s).digest('hex');
const equal = (a,b) => typeof a === 'string' && typeof b === 'string' && timingSafeEqual(Buffer.from(hash(a),'hex'),Buffer.from(hash(b),'hex'));
const min=60000, day=86400000, alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
// DSH_REMOTE_ACCESS_DIR wins; the pre-rename DSH_VPN_LOGIN_DIR stays honoured as an alias.
export const defaultStateDir = () => resolve(process.env.DSH_REMOTE_ACCESS_DIR || process.env.DSH_VPN_LOGIN_DIR || join(homedir(),'.dsh','remote-access'));
export class AuthError extends Error { constructor(code,status=401){ super(code); this.code=code; this.status=status; } }
const fail=(code,status)=>{throw new AuthError(code,status)};
function base32(buf){let v=0,n=0,s=''; for(const b of buf){v=(v<<8)|b;n+=8;while(n>=5){n-=5;s+=alphabet[(v>>>n)&31];}}if(n)s+=alphabet[(v<<(5-n))&31];return s;}
function totp(key,step){const b=Buffer.alloc(8); b.writeBigUInt64BE(BigInt(step)); const h=createHmac('sha1',Buffer.from(key,'hex')).update(b).digest(), i=h[19]&15; return String((h.readUInt32BE(i)&0x7fffffff)%1000000).padStart(6,'0');}
function matchStep(t,code,now){const s=Math.floor(now/30000);for(const i of [s,s-1,s+1])if(i>=0 && i>t.last && equal(totp(t.key,i),code))return i;return null;}
const otp=()=>String(randomInt(1000000)).padStart(6,'0');
const derive=(pw,salt)=>kdf(pw,salt,32,{N:32768,r:8,p:1,maxmem:64*1024*1024});
// Tell credentials Feishu rejected, an unreachable API, and a refused message
// apart so the CLI and the settings page can say what to fix. The upstream
// msg rides along as `detail` for the local CLI; the admin API still exposes
// only the code.
const upstreamDetail=data=>typeof data?.msg==='string'&&data.msg.trim().length>0&&data.msg.length<=200?data.msg.trim():undefined;
async function sendBot({appId,appSecret,openId},code,purpose){
  async function post(path,body,token){let data;try{const r=await fetch('https://open.feishu.cn/open-apis/'+path,{method:'POST',headers:{'content-type':'application/json',...(token?{authorization:'Bearer '+token}:{})},body:JSON.stringify(body),signal:AbortSignal.timeout(8000),redirect:'error'});data=await r.json();}catch{} if(!data||typeof data.code!=='number')fail('feishu_unavailable',503);if(data.code!==0)throw Object.assign(new AuthError(token?'feishu_message_rejected':'feishu_credentials_rejected',502),{detail:upstreamDetail(data)});return data;}
  const r=await post('auth/v3/tenant_access_token/internal',{app_id:appId,app_secret:appSecret});if(!r.tenant_access_token)fail('feishu_credentials_rejected',502);
  await post('im/v1/messages?receive_id_type=open_id',{receive_id:openId,msg_type:'text',content:JSON.stringify({text:`DSH ${purpose==='bind'?'绑定飞书':'登录'}验证码：${code}（3 分钟有效）。请勿转发。`})},r.tenant_access_token);
}
// Errors from the DSH Feishu bot service, mapped to this module's codes.
const BOT_ERRORS={binding_changed:['feishu_binding_changed',409],feishu_unbound:['feishu_binding_changed',409],feishu_credentials_rejected:['feishu_credentials_rejected',502],feishu_message_rejected:['feishu_message_rejected',502],feishu_unavailable:['feishu_unavailable',503],rate_limited:['rate_limited',429]};
const botFailure=e=>{const [code,status]=BOT_ERRORS[e?.code]??['feishu_unavailable',503];return Object.assign(new AuthError(code,status),e?.detail?{detail:e.detail}:{});};
// feishuBot: getter for the dsh-plugin-feishu-bot service. A factor bound through it stores only the
// binding fingerprint; a legacy factor (bound before that plugin) keeps its own credentials and sendBot.
export function openAuth({stateDir=defaultStateDir(),now=Date.now,sendFeishuMessage=sendBot,feishuBot=()=>undefined}={}){
  mkdirSync(stateDir,{recursive:true,mode:0o700});const dir=lstatSync(stateDir);if(!dir.isDirectory() || (dir.mode&0o077)) throw Error('stateDir must be a private (0700) directory');
  const dbPath=join(stateDir,'auth.sqlite');const db=new DatabaseSync(dbPath);chmodSync(dbPath,0o600);
  db.exec(`PRAGMA busy_timeout=5000; PRAGMA secure_delete=ON;
    CREATE TABLE IF NOT EXISTS cfg(k TEXT PRIMARY KEY,v TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS challenge(k TEXT PRIMARY KEY,ip TEXT,exp INTEGER,tries INTEGER DEFAULT 0,otp TEXT,otpExp INTEGER);
    CREATE TABLE IF NOT EXISTS devices(k TEXT PRIMARY KEY,id TEXT UNIQUE,label TEXT,createdAt INTEGER,expiresAt INTEGER);
    CREATE TABLE IF NOT EXISTS limits(k TEXT PRIMARY KEY,n INTEGER,exp INTEGER);
    CREATE TABLE IF NOT EXISTS recovery(k TEXT PRIMARY KEY);`);
  const run=(sql,...p)=>db.prepare(sql).run(...p), one=(sql,...p)=>db.prepare(sql).get(...p);
  const get=k=>JSON.parse(one('SELECT v FROM cfg WHERE k=?',k)?.v || 'null');const put=(k,v)=>run('INSERT OR REPLACE INTO cfg VALUES(?,?)',k,JSON.stringify(v));
  const tx=fn=>{db.exec('BEGIN IMMEDIATE');try{const r=fn();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}};
  tx(()=>{if(!db.prepare('PRAGMA table_info(devices)').all().some(c=>c.name==='lastSeenAt')){db.exec('ALTER TABLE devices ADD COLUMN lastSeenAt INTEGER NOT NULL DEFAULT 0; UPDATE devices SET lastSeenAt=createdAt');}});
  const reset=()=>db.exec('DELETE FROM challenge;DELETE FROM devices');
  const rate=(key,count,ms)=>{const t=now();run('DELETE FROM limits WHERE exp<=?',t);const r=one('SELECT n FROM limits WHERE k=?',key);if(r?.n>=count)fail('rate_limited',429);run('INSERT INTO limits VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=n+1',key,t+ms);};
  const gate=(ip)=>{if(typeof ip!=='string'||!ip||ip.length>128)fail('invalid_request',400);return hash(ip);};
  const lookup=(ch,ip)=>{const k=typeof ch==='string'&&ch.length<=128?hash(ch):'';const r=one('SELECT * FROM challenge WHERE k=? AND ip=? AND exp>? AND tries<5',k,gate(ip),now());if(!r)fail('invalid_challenge');return r;};
  const methods=()=>[...(get('totp')?['totp']:[]),...(get('feishu')?['feishu']:[]),...(one('SELECT 1 FROM recovery LIMIT 1')?['recovery']:[])];
  // Display-only: which path the factor uses and whether the bot it was verified with is still the bound one.
  const feishuState=()=>{const c=get('feishu');if(!c)return null;if(c.via!=='feishu-bot')return {via:'legacy',appId:c.appId};let b;try{b=feishuBot();}catch{b=undefined;}if(!b)return {via:'feishu-bot',appId:c.appId};let fp;try{fp=b.status()?.fingerprint;}catch{fp=undefined;}return {via:'feishu-bot',appId:c.appId,stale:fp!==c.fingerprint};};
  let active=0;
  return {
    close:()=>db.close(),status:()=>({passwordSet:!!get('password'),methods:methods(),feishu:feishuState()}),
    async setPassword(pw){if(typeof pw!=='string'||pw.length<12||Buffer.byteLength(pw)>1024)fail('password_requires_12_to_1024',400);const salt=secret(), digest=(await derive(pw,salt)).toString('hex');tx(()=>{put('password',{salt,digest});reset();});},
    startTotp(){const key=randomBytes(20), s=base32(key);put('pendingTotp',{key:key.toString('hex'),last:-1,exp:now()+10*min});return {secret:s,uri:`otpauth://totp/DSH:owner?secret=${s}&issuer=DSH&algorithm=SHA1&digits=6&period=30`};},
    confirmTotp(code){tx(()=>{const t=get('pendingTotp');const step=t&&t.exp>now()?matchStep(t,code,now()):null;if(step==null)fail('invalid_code');put('totp',{key:t.key,last:step});put('pendingTotp',null);reset();});},
    async startBotFeishu(){const b=feishuBot();if(!b)fail('feishu_bot_unavailable',503);let r;try{r=await b.beginVerification({label:'远程登录绑定'});}catch(e){throw botFailure(e);}return {nonce:r.nonce,expiresAt:r.expiresAt};},
    confirmBotFeishu(nonce,code){const b=feishuBot();if(!b)fail('feishu_bot_unavailable',503);const v=b.verify(nonce,code);if(!v)fail('invalid_code');tx(()=>{put('feishu',{via:'feishu-bot',fingerprint:v.fingerprint,appId:v.appId,openId:v.openId,revision:secret()});put('pendingFeishu',null);reset();});},
    makeRecoveryCodes(){return tx(()=>{if(!get('totp')&&!get('feishu'))fail('bind_factor_first',409);const codes=Array.from({length:10},()=>randomBytes(12).toString('hex'));db.exec('DELETE FROM recovery');for(const c of codes)run('INSERT INTO recovery VALUES(?)',hash(c));return codes;});},
    async beginLogin({password,ip}){const addr=gate(ip);if(typeof password!=='string'||Buffer.byteLength(password)>1024)fail('invalid_credentials');const p=get('password');if(!p||!methods().length)fail('not_configured',503);if(active>=4)fail('rate_limited',429);tx(()=>{rate('pw-global',120,min);rate('pw:'+addr,10,min);});active++;let ok;try{ok=equal((await derive(password,p.salt)).toString('hex'),p.digest);}finally{active--;}
      if(!ok)fail('invalid_credentials');return tx(()=>{if(get('password')?.salt!==p.salt)fail('invalid_credentials');const challenge=secret(), expiresAt=now()+5*min;run('DELETE FROM challenge WHERE exp<=?',now());run('INSERT INTO challenge(k,ip,exp) VALUES(?,?,?)',hash(challenge),addr,expiresAt);return {challenge,methods:methods(),expiresAt};});},
    async sendFeishu({challenge,ip}){const {config,code}=tx(()=>{const r=lookup(challenge,ip),config=get('feishu');if(!config)fail('factor_unavailable',409);rate('send-global',8,10*min);rate('send:'+r.ip,1,30000);const code=otp();run('UPDATE challenge SET otp=?,otpExp=? WHERE k=?',hash(challenge+code),now()+3*min,r.k);return {code,config};});
      if(config.via!=='feishu-bot')return sendFeishuMessage({appId:config.appId,appSecret:config.appSecret,openId:config.openId},code,'login');
      if(typeof config.fingerprint!=='string'||!config.fingerprint)fail('feishu_binding_changed',409);
      const b=feishuBot();if(!b)fail('feishu_bot_unavailable',503);
      try{await b.sendOwnerText(`DSH 登录验证码：${code}（3 分钟有效）。请勿转发。`,randomBytes(16).toString('hex'),{expectFingerprint:config.fingerprint});}catch(e){throw botFailure(e);}},
    finishLogin({challenge,ip,method,code,remember=false,label=''}){if(typeof code!=='string'||code.length>100)fail('invalid_code');const result=tx(()=>{const r=lookup(challenge,ip);rate('verify-global',120,min);rate('verify:'+r.ip,15,min);run('UPDATE challenge SET tries=tries+1 WHERE k=?',r.k);let ok=false;
      if(method==='totp'){const t=get('totp'),step=t?matchStep(t,code,now()):null;if(step!=null){put('totp',{...t,last:step});ok=true;}}
      if(method==='recovery')ok=Boolean(run('DELETE FROM recovery WHERE k=?',hash(code)).changes);
      if(method==='feishu')ok=!!r.otp&&r.otpExp>now()&&equal(r.otp,hash(challenge+code));if(!ok)return null;
      const token=secret(),id=randomBytes(12).toString('hex'),createdAt=now(),expiresAt=createdAt+(remember===true?7*day:12*60*min);run('DELETE FROM challenge WHERE k=?',r.k);run('DELETE FROM devices WHERE expiresAt<=?',createdAt);if(one('SELECT COUNT(*) AS n FROM devices').n>=32)fail('device_limit',409);run('INSERT INTO devices(k,id,label,createdAt,expiresAt,lastSeenAt) VALUES(?,?,?,?,?,?)',hash(token),id,typeof label==='string'?label.slice(0,100):'',createdAt,expiresAt,createdAt);return {token,id,expiresAt};});if(!result)fail('invalid_code');return result;},
    session(token){if(typeof token!=='string'||token.length!==43)return null;const k=hash(token),t=now();const readDevice=()=>one('SELECT id,label,createdAt,expiresAt,lastSeenAt FROM devices WHERE k=? AND expiresAt>?',k,t)||null;const device=readDevice();if(!device||t-device.lastSeenAt<min)return device;run('UPDATE devices SET lastSeenAt=? WHERE k=? AND lastSeenAt<=? AND expiresAt>?',t,k,t-min,t);return readDevice();},
    listDevices(){return db.prepare('SELECT id,label,createdAt,expiresAt,lastSeenAt FROM devices WHERE expiresAt>? ORDER BY lastSeenAt DESC,id').all(now());},
    revokeDevice(id){return typeof id==='string'&&!!run('DELETE FROM devices WHERE id=?',id).changes;},
    revokeAll(){tx(reset);}
  };
}
