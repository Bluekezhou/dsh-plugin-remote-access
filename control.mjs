import { networkInterfaces } from 'node:os';
import { isIP } from 'node:net';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';
import { mkdirSync, lstatSync, openSync, closeSync, constants, fstatSync, readFileSync, writeFileSync, fsyncSync, renameSync, unlinkSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { createProxy, nativeTarget } from './proxy.mjs';
import { createGateway } from './server.mjs';
import { gatewayTransport } from './tls.mjs';

function reject(code,status=400){throw Object.assign(new Error(code),{code,status});}
function privateIP(host){
  const v=isIP(host);if(v===6)return /^f[cd]/i.test(host)&&!host.includes('%');
  if(v!==4)return false;const [a,b]=host.split('.').map(Number);
  return a===10||a===172&&b>=16&&b<32||a===192&&b===168||a===100&&b>=64&&b<128;
}
export function listenerConfig(host,port='7892'){
  if(typeof host!=='string'||!privateIP(host))reject('invalid_gateway_address');
  if(!['string','number'].includes(typeof port)||!/^\d+$/.test(port)||+port<1||+port>65535)reject('invalid_gateway_port');
  const u=new URL(`http://${isIP(host)===6?'['+host+']':host}:${port}`);
  return {host:u.hostname.replace(/^\[|\]$/g,''),port:+port,publicOrigin:u.origin};
}
export function listPrivateAddresses(){
  const seen=new Set(),out=[];for(const [name,rows] of Object.entries(networkInterfaces()))for(const {address,internal} of rows||[]){
    if(internal||!privateIP(address))continue;const {host}=listenerConfig(address);if(seen.has(host))continue;seen.add(host);out.push({host,name});
  }return out.sort((a,b)=>a.name.localeCompare(b.name)||a.host.localeCompare(b.host));
}
function ownerOnly(stat){return !(stat.mode & 0o077) && (!process.getuid||stat.uid===process.getuid());}
function store(dir){
  dir=resolve(dir);mkdirSync(dir,{mode:0o700,recursive:true});const st=lstatSync(dir);
  if(!st.isDirectory()||!ownerOnly(st))reject('insecure_state_directory');
  const path=join(dir,'gateway.json');
  return {
    read(){let fd;try{fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);}catch(e){if(e.code==='ENOENT')return null;throw e;}
      try{const stat=fstatSync(fd);if(!stat.isFile()||!ownerOnly(stat)||stat.size>1024)reject('invalid_gateway_config');
        const value=JSON.parse(readFileSync(fd,'utf8'));if(value?.version!==1||typeof value.enabled!=='boolean'||value.enabled&&(typeof value.host!=='string'||!Number.isInteger(value.port)||typeof value.allowNativeRemote!=='boolean'))reject('invalid_gateway_config');return value;
      }finally{closeSync(fd);}},
    save(data){const tmp=join(dir,`.gateway-${randomUUID()}.tmp`);const fd=openSync(tmp,'wx',0o600);
      try{try{writeFileSync(fd,JSON.stringify({version:1,...data})+'\n');fsyncSync(fd);}finally{closeSync(fd);}renameSync(tmp,path);}finally{try{unlinkSync(tmp);}catch(e){if(e.code!=='ENOENT')throw e;}}
    }
  };
}
/** The only upstream input is ctx.webServer.getOrigin(); no user input chooses an upstream. */
export function createControl({routes,stateDir,auth,upstreamOrigin,getLaunchToken}){
  const file=store(stateDir);let gateway=null,config=null,lastError=null,pending=Promise.resolve(),disposed=false;
  let nativeRemote=true;try{nativeRemote=nativeTarget(upstreamOrigin).nativeRemote;}catch{/* Keep management available but never enable an unsupported transport. */}
  const status=()=>({running:!!gateway,host:config?.host??null,port:config?.port??7892,publicOrigin:gateway?config.publicOrigin:null,nativeRemote,allowNativeRemote:config?.allowNativeRemote===true,lastError});
  const serial=fn=>{const result=pending.then(fn);pending=result.catch(()=>{});return result;};
  function halt(){const old=gateway;gateway=null;if(old)old.close();}
  async function start(input,save){
    if(disposed)reject('control_closed',409);if(!input || typeof input.host!=='string')reject('invalid_gateway_address');
    const conf={...listenerConfig(input.host,input.port),allowNativeRemote:input.allowNativeRemote===true};
    if(!listPrivateAddresses().some(x=>x.host===conf.host))reject('gateway_address_not_local');
    const {publicOrigin,tlsOptions}=gatewayTransport(conf.host,conf.port,process.env,stateDir);
    conf.publicOrigin=publicOrigin;
    const native=nativeTarget(upstreamOrigin);nativeRemote=native.nativeRemote;
    if(nativeRemote&&!conf.allowNativeRemote)reject('native_remote_requires_confirmation',409);
    if(native.up.origin===conf.publicOrigin)reject('gateway_matches_native');
    const factors=auth.status();if(!factors.passwordSet||!factors.methods.some(x=>x==='totp'||x==='feishu'))reject('bind_password_and_factor_first',409);
    if(gateway){if(config.publicOrigin!==conf.publicOrigin)reject('stop_before_changing_gateway',409);return status();}
    const proxy=createProxy({routes,upstreamOrigin,publicOrigin:conf.publicOrigin,getLaunchToken,allowNativeRemote:conf.allowNativeRemote});
    const next=createGateway({auth,proxy,publicOrigin:conf.publicOrigin,tlsOptions});
    try{const ready=once(next.server,'listening');next.server.listen({host:conf.host,port:conf.port,exclusive:true});await ready;
      if(save)file.save({enabled:true,host:conf.host,port:conf.port,allowNativeRemote:conf.allowNativeRemote});
      gateway=next;config=conf;lastError=null;return status();
    }catch(e){next.close();throw e;}
  }
  const report=e=>lastError=typeof e.code==='string'&&/^[a-zA-Z0-9_]+$/.test(e.code)?e.code:'gateway_operation_failed';
  const enable=input=>serial(async()=>{try{return await start(input,true);}catch(e){report(e);throw e;}});
  const disable=()=>serial(()=>{if(disposed)reject('control_closed',409);halt();try{file.save({enabled:false});lastError=null;return status();}catch(e){report(e);throw e;}});
  return {status,enable,disable,start:enable,stop:disable,
    restore:(fallback)=>serial(async()=>{try{if(disposed)reject('control_closed',409);const saved=file.read();if(saved?saved.enabled:!!fallback)await start(saved||fallback,false);}catch(e){report(e);}return status();}),
    close:()=>serial(()=>{disposed=true;halt();})};
}
