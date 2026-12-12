import { createTransportServer } from './tls.mjs';
import { servePwaAsset } from './pwa-assets.mjs';
import { loginPage, factorPage, devicesPage } from './pages.mjs';

const base = '/_vpn';
function cookie(req, name) {
  const parts = (req.headers.cookie || '').split(';').map(x => x.trim()).filter(x => x.startsWith(name+'='));
  return parts.length === 1 ? parts[0].slice(name.length+1) : '';
}
function setCookie(name,value,age) {
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Strict${name.startsWith('__Host-')?'; Secure':''}${age === undefined ? '' : '; Max-Age='+age}`;
}
function reply(res, status, body='', type='text/plain; charset=utf-8', headers={}) {
  res.writeHead(status, {'Content-Type':type,'Cache-Control':'no-store','Referrer-Policy':'same-origin','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'", ...headers});res.end(body);
}
const html=(res,status,body,headers)=>reply(res,status,body,'text/html; charset=utf-8',headers);
const redirect=(res,to,cookies=[])=>reply(res,303,'',undefined,{Location:to,'Set-Cookie':cookies});
async function form(req) {
  if(req.headers['content-type']?.split(';')[0] !== 'application/x-www-form-urlencoded') throw Object.assign(new Error(),{status:415});
  let bytes=0; const chunks=[];
  for await(const part of req){ if((bytes+=part.length)>8192) throw Object.assign(new Error(),{status:413}); chunks.push(part); }
  const data=new URLSearchParams(Buffer.concat(chunks).toString());
  for(const k of data.keys()) if(data.getAll(k).length!==1) throw Object.assign(new Error(),{status:400});
  return data;
}
export function createGateway({auth,proxy,publicOrigin,tlsOptions=null}) {
  if ((new URL(publicOrigin).protocol==='https:') !== !!tlsOptions) throw Error('gateway_transport_mismatch');
  const prefix=tlsOptions?'__Host-':'';
  const sid=prefix+'dsh_vpn_sid', challenge=prefix+'dsh_vpn_challenge';
  const origin = new URL(publicOrigin), steps=new Map(), active=new Map();
  const trusted=(req,strict=false)=>req.headers.host===origin.host && req.headers['sec-fetch-site']!=='cross-site' && (req.headers.origin===origin.origin || (!req.headers.origin && !strict));
  const forget=id=>{active.delete(id);proxy.revoke(id);};
  function sweep(){
    for(const [key,x] of steps) if(x.expiresAt<=Date.now()) steps.delete(key);
    if(!active.size)return;
    let live; try{live=new Set(auth.listDevices().filter(x=>x.expiresAt>Date.now()).map(x=>x.id));}catch{live=new Set();}
    for(const id of active.keys())if(!live.has(id))forget(id);
  }
  const timer=setInterval(sweep,1000);timer.unref();
  async function handle(req,res){
    const p=req.url, post=req.method==='POST', get=req.method==='GET';
    if (!trusted(req,!['GET','HEAD'].includes(req.method))) {
      // A link from the local DSH settings page is a cross-site navigation. Only
      // Start a fresh same-origin navigation so Strict cookies can be checked.
      // Never inspect credentials or forward the external navigation itself.
      if (req.headers.host===origin.host && get && ['/',base+'/devices',base+'/login'].includes(p) && req.headers['sec-fetch-mode']==='navigate') {
        const dest=p===base+'/devices'?base+'/devices':'/';
        return html(res,200,`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="0;url=${dest}"><title>进入远程工作区</title><p><a href="${dest}">继续访问工作区</a></p></html>`);
      }
      return reply(res,403);
    }
    if (p.startsWith('/_vpn-admin')) return reply(res,403);
    if (servePwaAsset(req,res)) return;
    const token=cookie(req,sid), ch=cookie(req,challenge), ip=req.socket.remoteAddress, step=steps.get(ch);
    const user=token && auth.session(token);
    if(user && ((get && p===base+'/login') || (post && [base+'/login',base+'/send',base+'/verify'].includes(p))))return redirect(res,'/');
    if(get && p===base+'/login')return html(res,200,loginPage());
    if(!p.startsWith(base+'/')){
      if(!user)return get && (p==='/' || req.headers.accept?.includes('text/html')) ? redirect(res,base+'/login') : reply(res,401);
      active.set(user.id,true);return proxy.http(req,res,user.id);
    }
    if(get && p===base+'/devices' && user)return html(res,200,devicesPage({devices:auth.listDevices(),currentId:user.id,publicOrigin}));
    if(!post)return reply(res,user?404:401);
    const data=await form(req);
    try{
      if(p===base+'/login'){
        const x=await auth.beginLogin({password:data.get('password')||'',ip});
        if(steps.size>=1024)steps.delete(steps.keys().next().value);
        steps.set(x.challenge,{methods:x.methods,expiresAt:x.expiresAt});
        return html(res,200,factorPage(x),{'Set-Cookie':setCookie(challenge,x.challenge,Math.max(1,Math.ceil((x.expiresAt-Date.now())/1000)))});
      }
      if(p===base+'/send' || p===base+'/verify'){
        if(!step || step.expiresAt<=Date.now())return html(res,401,loginPage({message:'验证已过期，请重新输入密码。'}));
        if(p===base+'/send'){
          await auth.sendFeishu({challenge:ch,ip});return html(res,200,factorPage({...step,selectedMethod:'feishu',message:'验证码已发送到绑定的飞书账号。'}));
        }
        const remember=data.get('remember')==='1';
        const session=await auth.finishLogin({challenge:ch,ip,method:data.get('method'),code:data.get('code')||'',remember,label:data.get('label')||'浏览器'});
        steps.delete(ch);return redirect(res,'/',[setCookie(challenge,'',0),setCookie(sid,session.token,remember?Math.max(1,Math.floor((session.expiresAt-Date.now())/1000)):undefined)]);
      }
      if(!user)return reply(res,401);
      if(p===base+'/logout'||p===base+'/revoke'){
        const id=p.endsWith('/logout')?user.id:data.get('id');auth.revokeDevice(id);forget(id);
        return id===user.id?redirect(res,base+'/login',[setCookie(sid,'',0)]):redirect(res,base+'/devices');
      }
      return reply(res,404);
    }catch(e){
      const status=[400,401,403,409,429,503].includes(e.status)?e.status:503;
      // A refused Feishu delivery is not a transient outage: say what to fix.
      const undeliverable=p===base+'/send'?{feishu_credentials_rejected:'飞书机器人凭据已失效，请在 DSH 原生入口的「设置 → 飞书机器人」重新绑定，或改用其他验证方式。',feishu_message_rejected:'飞书验证码未能发送：请确认机器人已发布且可向你私聊发送消息，或改用其他验证方式。',feishu_binding_changed:'飞书机器人已换绑或解绑，此飞书验证方式需要在「设置 → 远程访问」重新验证。请改用其他验证方式。',feishu_bot_unavailable:'DSH 飞书机器人插件未启用，暂时无法发送飞书验证码。请改用其他验证方式。'}[e.code]:undefined;
      const message=undeliverable??(status===429?'尝试过于频繁，请稍后再试。':status===503?'验证服务暂不可用。':'验证失败，请检查输入或重新登录。');
      return html(res,status,step && p!==base+'/login'?factorPage({...step,message}):loginPage({message}));
    }
  }
  const server=createTransportServer(tlsOptions,{requestTimeout:30000,headersTimeout:15000},(req,res)=>handle(req,res).catch(e=>{if(res.headersSent)res.destroy();else reply(res,[413,415,400].includes(e.status)?e.status:503);}));
  server.on('upgrade',(req,socket,head)=>{
    const deny=status=>socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
    try{if(!trusted(req,true))return deny('403 Forbidden');const user=auth.session(cookie(req,sid));if(!user)return deny('401 Unauthorized');active.set(user.id,true);Promise.resolve(proxy.upgrade(req,socket,head,user.id)).catch(()=>socket.destroy());}catch{socket.destroy();}
  });
  return {server,close(){clearInterval(timer);steps.clear();active.clear();proxy.close();server.close();server.closeAllConnections();}};
}
