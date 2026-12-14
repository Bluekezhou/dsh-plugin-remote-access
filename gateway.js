import {openAuth,defaultStateDir} from './auth.mjs?v=bot1';
import {createAdmin,publicInfo} from './admin.mjs?v=bot1';
import {createControl,listPrivateAddresses} from './control.mjs';
import {createRoutes} from './routes.mjs';
export const inject=['connection','webServer'];
// Request an entry only when the admitted device needs its server-side Cookie.
// Never follow a contributed URL or disclose one in diagnostics.
export function launchToken(ctx, origin) {
  const entries = [], base = origin + '/';
  ctx.emit(ctx.webServer, 'webserver/entry-url', base, entries);
  const matches = entries.filter(entry => entry.label === 'dsh web');
  if (matches.length !== 1) return;
  const url = matches[0].url;
  const prefix = base + '?token=';
  if (typeof url !== 'string' || !url.startsWith(prefix)) return;
  const token = url.slice(prefix.length);
  if (/^[A-Za-z0-9_-]{43}$/.test(token)) return token;
}
export async function apply(ctx){
  const stateDir=defaultStateDir(),upstreamOrigin=ctx.webServer.getOrigin(),feishuBot=()=>ctx.get('feishuBot'),auth=openAuth({stateDir,feishuBot});
  const routes=createRoutes((plugin,count)=>console.info(`[remote-routes] registered ${plugin}: ${count}`));
  ctx.provide('remoteAccessRoutes',routes.service);
  const control=createControl({routes,stateDir,auth,upstreamOrigin,getLaunchToken:()=>launchToken(ctx,upstreamOrigin)});
  ctx.effect(()=>async()=>{try{await control.close();}finally{auth.close();}});
  const handler=createAdmin({routes,auth,control,ctx,upstreamOrigin,listHosts:listPrivateAddresses,feishuBot});
  ctx.effect(()=>ctx.webServer.register({kind:'exact',path:'/_vpn-admin',auth:'required',handler}));
  ctx.on('webserver/index-inject',(table,peer)=>{const c=control.status();if(c.running && peer.principal.kind==='owner')table.push({kind:'global',name:'__DSH_PLUGIN_REMOTE_ACCESS_GATEWAY__',value:publicInfo(c.publicOrigin)});});
  const env=process.env,fallbackHost=env.DSH_REMOTE_ACCESS_HOST||env.DSH_VPN_LOGIN_HOST;
  await control.restore(fallbackHost?{host:fallbackHost,port:env.DSH_REMOTE_ACCESS_PORT||env.DSH_VPN_LOGIN_PORT||7892}:undefined);
}
