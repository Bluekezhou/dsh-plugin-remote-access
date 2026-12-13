// Only the gateway sees the mutable index. Consumers receive a traced Cordis
// service: the use-site fiber, not an id in the payload, owns the declaration.
function owner(ctx) {
  const visited = new Set();
  for (let fiber = ctx?.fiber; fiber && !visited.has(fiber); fiber = fiber.parent?.fiber) {
    if (fiber.uid === null) break;
    visited.add(fiber);
    if (fiber.entry) return fiber.entry.options?.name;
  }
}
const rule = (plugin,path,marker,legacy=false) => ({plugin,path,method:'POST',marker,legacy,
  forwarded:0,rejected:0,failed:0,lastReason:null});
const legacy = () => new Map(['settings','tasks'].map(name=>{
  const path=`/api/auto-memory/${name}`;
  return [path,rule('dsh-plugin-auto-memory',path,`x-auto-memory-${name==='tasks'?'task':name}`,true)];
}));
export function createRoutes(onRegistered=()=>{}) {
  const fallback=legacy(), live=new Map();
  let conflicts=0,unregistered=0;
  const get=path=>live.get(path)??fallback.get(path);
  function register(plugin, routes) {
    const ns=typeof plugin==='string' && /^dsh-plugin-([a-z][a-z0-9]*(?:-[a-z0-9]+)*)$/.exec(plugin)?.[1];
    if(!ns || ns.length>64 || !Array.isArray(routes) || !routes.length || routes.length>32 || live.size+routes.length>256)
      throw Error('Invalid remote access plugin or route count');
    const batch=new Map();
    for(const item of routes){
      const {method,path,marker}=item??{};
      if(method!=='POST'||Object.keys(item).length!==3||typeof path!=='string'||path.length>192||!path.startsWith(`/api/${ns}/`)||
        !/^\/api\/(?:[a-z0-9-]+\/)+[a-z0-9-]+$/.test(path)||typeof marker!=='string'||marker.length>96||
        !marker.startsWith(`x-${ns}-`)||!/^x-[a-z0-9]+(?:-[a-z0-9]+)+$/.test(marker)||
        /^x-(?:forwarded|real-ip|original|http-method|method-override|rewrite|proxy|auth|dsh)(?:-|$)/.test(marker))
        throw Error('Invalid remote access POST marker');
      if(batch.has(path)||live.has(path)||(fallback.has(path)&&fallback.get(path).marker!==marker)){
        conflicts++;throw Error('Conflicting remote access declaration');
      }
      batch.set(path,rule(plugin,path,marker));
    }
    for(const [path,row] of batch)live.set(path,row);
    try { onRegistered(plugin,batch.size); } catch { /* diagnostics never own a registration */ }
    return ()=>{for(const [path,row] of batch)if(live.get(path)===row)live.delete(path);};
  }
  const service={
    [Symbol.for('cordis.tracker')]:{property:'ctx',noShadow:true},
    register(routes){
      const ctx=this.ctx;
      const plugin=owner(ctx);
      if(!plugin)throw Error('Missing remote access plugin owner');
      return ctx.effect(()=>register(plugin,routes));
    },
  };
  return {service,get,register,
    unknown(){unregistered++;},
    snapshot(){return {conflicts,unregistered,entries:[...new Map([...fallback,...live]).values()].map(r=>({...r}))};},
  };
}
