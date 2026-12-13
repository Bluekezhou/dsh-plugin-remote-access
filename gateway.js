import {openAuth,defaultStateDir} from './auth.mjs?v=bot1';
import {createAdmin,publicInfo} from './admin.mjs?v=bot1';
import {createControl,listPrivateAddresses} from './control.mjs';
import {createRoutes} from './routes.mjs';
export const inject=['connection','webServer'];
export async function apply(ctx){
  const stateDir=defaultStateDir(),upstreamOrigin=ctx.webServer.getOrigin(),connection=ctx.connection,feishuBot=()=>ctx.get('feishuBot'),auth=openAuth({stateDir,feishuBot});
  const routes=createRoutes((plugin,count)=>console.info(`[remote-routes] registered ${plugin}: ${count}`));
  ctx.provide('remoteAccessRoutes',routes.service);
  const control=createControl({routes,stateDir,auth,upstreamOrigin,getLaunchToken:()=>new URL(connection.authenticatedUrl(upstreamOrigin+'/')).searchParams.get('token')});
  ctx.effect(()=>async()=>{try{await control.close();}finally{auth.close();}});
  const handler=createAdmin({routes,auth,control,connection,upstreamOrigin,listHosts:listPrivateAddresses,feishuBot});
  ctx.effect(()=>ctx.webServer.register({kind:'exact',path:'/_vpn-admin',handler}));
  ctx.on('webserver/index-inject',(table,peer)=>{const c=control.status();if(c.running && peer.principal.kind==='owner')table.push({kind:'global',name:'__DSH_PLUGIN_REMOTE_ACCESS_GATEWAY__',value:publicInfo(c.publicOrigin)});});
  const env=process.env,fallbackHost=env.DSH_REMOTE_ACCESS_HOST||env.DSH_VPN_LOGIN_HOST;
  await control.restore(fallbackHost?{host:fallbackHost,port:env.DSH_REMOTE_ACCESS_PORT||env.DSH_VPN_LOGIN_PORT||7892}:undefined);
}
