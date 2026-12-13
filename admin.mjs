// Only mount on the original, authenticated DSH web server. The VPN gateway must never forward this namespace.
import qr from 'qrcode-generator';
import {randomBytes} from 'node:crypto';

function image(text) { const m=qr(0,'M');m.addData(text);m.make();return m.createDataURL(5,20); }
export const publicInfo = origin => ({origin,qr:image(origin+'/')});
const fail=(status,code)=>{throw Object.assign(new Error(code),{status,code});};
async function readJSON(req) {
  if (req.headers['content-type']?.split(';')[0].trim() !== 'application/json') fail(415,'expected_json');
  const chunks=[];let size=0;
  for await(const b of req){if((size+=b.length)>8192)fail(413,'too_large');chunks.push(b);}
  let data;try{data=JSON.parse(Buffer.concat(chunks).toString());}catch{fail(400,'invalid_json');}
  if(!data||Array.isArray(data)||typeof data!=='object')fail(400,'invalid_json');return data;
}
// The Feishu factor is verified through the DSH Feishu bot (dsh-plugin-feishu-bot); this page never sees its credentials.
export function createAdmin({routes,auth,control,connection,upstreamOrigin,listHosts,feishuBot=()=>undefined}) {
  let binding=null;
  function cancel(){if(binding)clearTimeout(binding.timer);binding=null;}
  function expire(at){clearTimeout(binding.timer);binding.expiresAt=at;binding.timer=setTimeout(cancel,Math.max(1,at-Date.now()));binding.timer.unref();}
  function check(id){if(!binding || binding.id!==id || binding.expiresAt<=Date.now())fail(410,'feishu_qr_expired');}
  const reply=(res,status,data)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'"});res.end(JSON.stringify(data));};
  const botView=()=>{try{const s=feishuBot()?.status();return s&&typeof s.appId==='string'?{state:s.state,appId:s.appId}:{state:s?.state==='loading'?'loading':'unbound'};}catch{return null;}};
  const state=()=>{const c=control.status(),interfaces=listHosts();return {...auth.status(),routes:routes?.snapshot(),feishuBot:botView(),devices:auth.listDevices(),interfaces,hosts:interfaces.map(i=>i.host),nativeRemote:c.nativeRemote,enabled:c.running,host:c.host,port:c.port||7892,origin:c.publicOrigin||null,...c.running?publicInfo(c.publicOrigin):{},lastError:c.lastError||null};};
  let writing=false;
  return async(req,res)=>{
    let lock=false;
    try{
      if(req.url!=='/_vpn-admin')fail(404,'not_found');
      const a=connection.admit(req);if(a.rejection)fail(a.rejection,'native_login_required');
      if(!a.peer || a.peer.id!==connection.browserPeer.id || a.peer.principal.kind!=='owner')fail(403,'native_browser_required');
      if(req.method==='GET')return reply(res,200,state());
      if(req.method!=='POST')fail(405,'method_not_allowed');
      if(req.headers.origin!==new URL(upstreamOrigin).protocol+'//'+req.headers.host || req.headers['sec-fetch-site']==='cross-site')fail(403,'same_origin_required');
      const d=await readJSON(req);if(writing)fail(409,'busy');writing=lock=true;
      let extra;
      switch(d.action){
        case 'password':await auth.setPassword(d.password);cancel();break;
        case 'totp-start':{if(!auth.status().passwordSet)fail(409,'password_required');const t=auth.startTotp();extra={qr:image(t.uri),secret:t.secret};break;}
        case 'totp-confirm':auth.confirmTotp(d.code);break;
        case 'feishu-bot-start':{
          if(!auth.status().passwordSet)fail(409,'password_required');cancel();
          const {nonce,expiresAt}=await auth.startBotFeishu();binding={id:randomBytes(32).toString('base64url'),nonce};expire(expiresAt);
          extra={phase:'confirm',bindingId:binding.id,expiresAt};break;
        }
        case 'feishu-cancel':check(d.bindingId);cancel();break;
        case 'feishu-confirm':check(d.bindingId);auth.confirmBotFeishu(binding.nonce,d.code);cancel();break;
        case 'recovery':extra={codes:auth.makeRecoveryCodes()};break;
        case 'revoke':if(!auth.revokeDevice(d.id))fail(404,'device_not_found');break;
        case 'enable':await control.enable({host:d.host,port:d.port,allowNativeRemote:d.allowNativeRemote===true});break;
        case 'disable':await control.disable();break;
        default:fail(400,'invalid_action');
      }
      return reply(res,200,{...state(),...(extra?{extra}:{})});
    }catch(e){const status=e.status>=400 && e.status<=599?e.status:500;return reply(res,status,{error:typeof e.code==='string' && /^[a-zA-Z0-9_-]{1,60}$/.test(e.code)?e.code:'operation_failed'});}finally{if(lock)writing=false;}
  };
}
