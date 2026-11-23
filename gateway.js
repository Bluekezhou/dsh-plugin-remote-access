import {openAuth,defaultStateDir} from './auth.mjs?v=qr1';
import {createAdmin,publicInfo} from './admin.mjs?v=qr1';
import {createControl,listPrivateAddresses} from './control.mjs';
export const inject=['connection','webServer'];
export async function apply(ctx){
  const stateDir=defaultStateDir(),upstreamOrigin=ctx.webServer.getOrigin(),connection=ctx.connection,auth=openAuth({stateDir});
  const control=createControl({stateDir,auth,upstreamOrigin,getLaunchToken:()=>new URL(connection.authenticatedUrl(upstreamOrigin+'/')).searchParams.get('token')});
  ctx.effect(()=>async()=>{try{await control.close();}finally{auth.close();}});
  const handler=createAdmin({auth,control,connection,upstreamOrigin,listHosts:listPrivateAddresses});
  ctx.effect(()=>ctx.webServer.register({kind:'exact',path:'/_vpn-admin',handler}));
  ctx.on('webserver/index-inject',(table,peer)=>{const c=control.status();if(c.running && peer.principal.kind==='owner')table.push({kind:'global',name:'__DSH_PLUGIN_REMOTE_ACCESS_GATEWAY__',value:publicInfo(c.publicOrigin)});});
  await control.restore(process.env.DSH_VPN_LOGIN_HOST?{host:process.env.DSH_VPN_LOGIN_HOST,port:process.env.DSH_VPN_LOGIN_PORT||7892}:undefined);
}
