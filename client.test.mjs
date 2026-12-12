import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
const src=readFileSync(new URL('./client.js',import.meta.url),'utf8');
test('loading, gateway and configured views use the same native settings typography',()=>{
  for(const [gateway,state] of [[false,null],[true,null],[false,{...fixture,interfaces:[]}]]) {
    let panel, module, i=0;const origin='https://fixture.invalid';
    const window={location:{origin},__DSH_REMOTE_ACCESS__:{type:'baseline'},__DSH_PLUGIN_REMOTE_ACCESS_GATEWAY__:gateway?{origin}:null,__ModuleLoader__:{load:m=>{module=m;}}};
    runInNewContext(src,{window});
    module.factory(()=>({Fragment:'fragment',createElement:(tag,props,...children)=>({tag,children}),useRef:()=>({}),useEffect(){},useState:v=>[i++===1?state:v,()=>{}]})).apply({
      effect:f=>f(),locale:{register(){},bind:()=>()=>''},slots:{inject:(_,f)=>f(),register:(_,p)=>{panel=p;}}});
    const styles=n=>n?.tag==='style'?n.children:n?.children?.flatMap(styles)??[];
    const css=styles(panel()).join('');assert.match(css,/\.vpn-admin\{[^}]*font:var\(--dsw-font-s-14\)/);
    assert.match(css,/\.vpn-admin h2\{[^}]*font:var\(--dsw-font-base-strong-16\)/);
    assert.match(css,/\.vpn-admin button\{[^}]*font:inherit/);
  }
});
const mod={exports:{}};runInNewContext(src,{module:mod,URL});
const {stage,request,gatewayAt,enableData,hostLabel,deny}=mod.exports;
const fixture={passwordSet:true,methods:['totp'],devices:[],hosts:['10.1.2.3'],enabled:false,port:7892};
const response=(value,status=200)=>new Response(JSON.stringify(value),{status,headers:{'Content-Type':'application/json'}});
const plain=x=>JSON.parse(JSON.stringify(x));
test('三步引导只把已绑定因子算作第二步完成',()=>{
 assert.equal(stage({...fixture,passwordSet:false}),1);assert.equal(stage({...fixture,methods:['recovery']}),2);
 assert.equal(stage(fixture),3);assert.equal(stage({...fixture,enabled:true}),4);
});
test('远程原生监听必须明确同意，地址与端口必须有效',()=>{
 const s={...fixture,nativeRemote:true};assert.throws(()=>enableData(s,s.hosts[0],7892,false),/确认/);
 assert.throws(()=>enableData(s,'0.0.0.0',7892,true),/VPN/);for(const port of ['bad',0,65536,4.2])assert.throws(()=>enableData(s,s.hosts[0],port,true),/端口/);
 assert.deepEqual(plain(enableData(s,s.hosts[0],'7892',true)),{host:s.hosts[0],port:7892,allowNativeRemote:true});
 assert.equal(enableData(fixture,s.hosts[0],7892,true).allowNativeRemote,undefined);
});
test('显示 VPN 网卡名称，兼容旧 hosts，并具体解释端口冲突',async()=>{
 assert.equal(hostLabel([{host:'10.0.0.1',name:'tun0'}],'10.0.0.1'),'10.0.0.1 · tun0');assert.equal(hostLabel([],'10.0.0.1'),'10.0.0.1');
 const {state}=await request(async()=>response({...fixture,lastError:'EADDRINUSE'}));assert.match(state.lastError,/端口已被占用/);
 await assert.rejects(request(async()=>response({error:'EADDRINUSE'},409),null,'enable'),/端口已被占用/);
});
test('匹配网关 Origin 或 GET 返回 403 被降为只读设备页',async()=>{
 assert.equal(gatewayAt({origin:'http://10.1.2.3:7892'},{origin:'http://10.1.2.3:7892'}),true);
 assert.equal(gatewayAt({origin:'http://127.0.0.1:7891'},{origin:'http://10.1.2.3:7892'}),false);
 assert.equal(await request(async()=>response({},403)),deny);
 await assert.rejects(request(async()=>response({},403),undefined,'disable'),/HTTP 403/);
});
test('敏感操作只发同源 JSON、不缓存、不跟随重定向、没有 URL 查询字符串',async()=>{
 const fields={password:'fixture-only-never-in-url'};const signal=new AbortController().signal;
 const {state,extra}=await request(async(path,opts)=>{assert.equal(path,'/_vpn-admin');assert.equal(opts.method,'POST');assert.equal(opts.mode,'same-origin');assert.equal(opts.credentials,'same-origin');assert.equal(opts.cache,'no-store');assert.equal(opts.redirect,'error');assert.equal(opts.signal,signal);assert.equal(opts.headers['Content-Type'],'application/json');assert.deepEqual(JSON.parse(opts.body),{action:'password',...fields});return response({...fixture,extra:{secret:'discard'},password:'discard'});},signal,'password',fields);
 assert.equal(extra,null);assert.equal(state.password,undefined);assert.equal(state.extra,undefined);
});
test('验证器回执只接收内联二维码，恢复码不能流入持久状态',async()=>{
 const f=async()=>response({...fixture,origin:'https://user:pass@bad.test',qr:'https://other.test/qr',extra:{qr:'data:image/gif;base64,R0lG',secret:'manual',codes:['recovery']}});
 const t=await request(f,null,'totp-start');assert.deepEqual(plain(t.extra),{qr:'data:image/gif;base64,R0lG',secret:'manual'});assert.equal(t.state.qr,'');assert.equal(t.state.origin,'');
 const r=await request(f,null,'recovery');assert.deepEqual(plain(r.extra),{codes:['recovery']});assert.ok(!JSON.stringify(r.state).includes('recovery'));
});
test('失效状态和服务端错误不会泄漏响应中的私密文本',async()=>{
 await assert.rejects(request(async()=>response({foo:1})),/有效的管理状态/);
 await assert.rejects(request(async()=>response({error:'some secret form field!'},404)),e=>e.message.includes('404') && !e.message.includes('secret'));
 await assert.rejects(request(async()=>response({error:'invalid_code'},401),undefined,'totp-confirm'),/验证码/);
});

test('飞书因子通过 DSH 飞书机器人验证：从私聊验证码开始，状态不含凭据',async()=>{
 const startExtra={phase:'confirm',bindingId:'owner-only',expiresAt:10000};
 const initial=await request(async()=>response({...fixture,feishuBot:{state:'ok',appId:'cli_x',appSecret:'discard'},feishu:{via:'legacy',appSecret:'discard'},extra:startExtra}),null,'feishu-bot-start');
 assert.deepEqual(plain(initial.state.feishuBot),{appId:'cli_x'});assert.deepEqual(plain(initial.state.feishu),{via:'legacy',stale:false});assert.deepEqual(plain(initial.extra),startExtra);
 await assert.rejects(request(async()=>response({...fixture,extra:{phase:'pending',bindingId:'x',expiresAt:1}}),null,'feishu-bot-start'),/确认信息/);
 const a=simulate(action=>action==='feishu-bot-start'?initial:{state:fixture});await a.flow.start();assert.equal(a.screens.at(-1).phase,'confirm');assert.ok(!JSON.stringify(a.screens).includes('owner-only'));
 await a.tick(2000);assert.equal(a.calls.length,1,'nothing to poll');await a.flow.confirm('123456');assert.deepEqual(a.calls.at(-1),['feishu-confirm',{bindingId:'owner-only',code:'123456'}]);
 await a.flow.confirm('123456');assert.equal(a.calls.length,2,'one-shot');
});
const turn=()=>new Promise(r=>setImmediate(r));
function simulate(handler){let time=1000,visible=true,next=0;const tasks=new Map(),calls=[],screens=[],problems=[];
 const flow=mod.exports.bindingFlow({rpc:async(a,f)=>{calls.push([a,plain(f)]);return handler(a,f);},paint:v=>screens.push(v),problem:v=>problems.push(v),active:()=>{},visible:()=>visible,now:()=>time,timer:(fn,ms)=>{tasks.set(++next,{fn,at:time+ms});return next;},untimer:k=>tasks.delete(k)});
 return {flow,calls,screens,problems,hide:v=>{visible=!v;flow.schedule();},tick:async(ms)=>{time+=ms;for(const [k,v] of [...tasks])if(tasks.has(k)&&v.at<=time){tasks.delete(k);v.fn();}await turn();}};}
const seed={extra:{phase:'confirm',bindingId:'private-instance',expiresAt:12000}};
test('只有发起面板才能 confirm；过期清除并取消',async()=>{
 const b=simulate(()=>{throw Error('unexpected');});await b.flow.confirm('123456');assert.equal(b.calls.length,0);
 const a=simulate(action=>action==='feishu-bot-start'?seed:{});await a.flow.start();await a.tick(11001);assert.equal(a.screens.at(-1),null);assert.equal(a.calls.at(-1)[0],'feishu-cancel');assert.match(a.problems.at(-1),/过期/);
});
test('卸载后迟到的启动回执只触发取消',async()=>{
 let resolve;const a=simulate(action=>action==='feishu-bot-start'?new Promise(r=>{resolve=r;}):{});const done=a.flow.start();await turn();await a.flow.dispose();resolve(seed);await done;assert.equal(a.screens.length,0);assert.equal(a.calls.at(-1)[0],'feishu-cancel');
});
test('不能从 GET 恢复绑定信息；机器人错误给出可操作的提示',async()=>{
 assert.equal((await request(async()=>response({...fixture,extra:seed.extra}))).extra,null);
 await assert.rejects(request(async()=>response({error:'feishu_bot_unavailable'},503),null,'feishu-bot-start'),/飞书机器人/);
 await assert.rejects(request(async()=>response({error:'feishu_binding_changed'},409),null,'feishu-confirm'),/换绑/);
});
