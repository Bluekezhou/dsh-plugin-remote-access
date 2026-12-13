(() => {
  'use strict';
  const id = 'dsh-remote-access-ui';
  const deny = Symbol('gateway');
  const copy = {
    zh: {
      title:'远程访问', routes:'插件接入与诊断', refresh:'刷新状态', unavailable:'暂无路由信息，请刷新状态。',
      scope:'总计自插件加载起，动态路由自本次注册起', conflicts:'注册冲突', unregistered:'疑似未登记请求',
      hint:'疑似未登记仅供排查，不能据此确定 HTTP 403 的原因。', empty:'暂无接入的插件路由。',
      legacy:'兼容路由', dynamic:'动态注册', marker:'标记请求头', forwarded:'携标记转发', rejected:'标记未放行', failed:'其中上游失败', reason:'最近原因',
      'reason-invalid-origin':'请求来源无效', 'reason-invalid-marker':'标记无效', 'reason-missing-marker':'缺少标记',
      'reason-upstream-403':'上游返回 HTTP 403', 'reason-upstream-error':'上游请求失败', 'reason-registration-changed':'路由注册已变更', 'reason-unknown':'未知原因',
    },
    en: {
      title:'Remote Access', routes:'Plugin routes and diagnostics', refresh:'Refresh status', unavailable:'Route data unavailable. Refresh status to try again.',
      scope:'Totals since plugin load; dynamic routes since registration', conflicts:'Registration conflicts', unregistered:'Possibly unregistered requests',
      hint:'This estimate does not identify the cause of an HTTP 403 response.', empty:'No plugin routes registered.',
      legacy:'Legacy', dynamic:'Dynamic', marker:'Marker header', forwarded:'Forwarded with marker', rejected:'Marker not forwarded', failed:'Of those forwarded, failed upstream', reason:'Last reason',
      'reason-invalid-origin':'Invalid origin', 'reason-invalid-marker':'Invalid marker', 'reason-missing-marker':'Missing marker',
      'reason-upstream-403':'Upstream returned HTTP 403', 'reason-upstream-error':'Upstream request failed', 'reason-registration-changed':'Route registration changed', 'reason-unknown':'Unknown reason',
    },
  };
  function routeSnapshot(routes) {
    const count=n=>Number.isSafeInteger(n)&&n>=0;
    if(!Array.isArray(routes?.entries)||!count(routes.conflicts)||!count(routes.unregistered))return null;
    const entries=[];
    for(const row of routes.entries){
      if(row?.method!=='POST')return null;
      const {plugin,path,method,marker,legacy,forwarded,rejected,failed,lastReason}=row;
      if(![plugin,path,marker].every(s=>typeof s==='string'&&s)||typeof legacy!=='boolean'||
         ![forwarded,rejected,failed].every(count)||(lastReason!==null&&typeof lastReason!=='string'))return null;
      // Do not echo arbitrary upstream error text into settings.
      const reason=lastReason===null||Object.hasOwn(copy.en,`reason-${lastReason}`)?lastReason:'unknown';
      entries.push({plugin,path,method,marker,legacy,forwarded,rejected,failed,lastReason:reason});
    }
    return {entries,conflicts:routes.conflicts,unregistered:routes.unregistered};
  }
  const qrImage = s => typeof s === 'string' && /^data:image\/(?:gif|png);base64,[\w+/=]+$/i.test(s) ? s : '';
  const safeOrigin = s => { try { const u = new URL(s); return ['http:', 'https:'].includes(u.protocol) && u.origin === s ? s : ''; } catch { return ''; } };
  function stage(s) { return !s.passwordSet ? 1 : !s.methods.some(m => m === 'totp' || m === 'feishu') ? 2 : !s.enabled ? 3 : 4; }
  function enableData(state, host, port, approved) {
    if (!state.hosts.includes(host)) throw Error('请选择本机 VPN 网卡的 IP 地址。');
    if (!/^\d+$/.test(String(port)) || +port < 1 || +port > 65535) throw Error('端口必须是 1 至 65535 的整数。');
    if (state.nativeRemote && !approved) throw Error('请先确认保留旧远程入口的影响。');
    return {host, port:+port, ...(state.nativeRemote ? {allowNativeRemote:true} : {})};
  }
  const messages = {invalid_code:'验证码不正确或已使用，请输入新码。',invalid_feishu_config:'飞书绑定服务配置异常，请联系管理员。',feishu_unavailable:'飞书暂时未能送达，请检查网络后重试。',feishu_credentials_rejected:'飞书拒绝了机器人凭据，请在「设置 → 飞书机器人」重新扫码绑定。',feishu_message_rejected:'机器人无法向你私聊发送消息：请确认应用已开启机器人能力并发布版本。',password_requires_12_to_1024:'密码至少 12 个字符，最多 1024 字节。',bind_factor_first:'请先绑定一种验证方式。',rate_limited:'尝试过于频繁，请稍后重试。',feishu_bot_unavailable:'「飞书机器人」插件未启用或尚未绑定机器人，请先在「设置 → 飞书机器人」绑定。',feishu_binding_changed:'飞书机器人已换绑或解绑，请重新验证。',feishu_qr_expired:'本次验证已过期，请重新开始。'};
  Object.assign(messages,{EADDRINUSE:'该 IP 的端口已被占用。请改用一个空闲端口后再启用。',EADDRNOTAVAIL:'所选地址当前不在主机上。请连接 VPN 并刷新网卡列表。',EACCES:'无权限监听此端口。请使用大于 1023 的空闲端口。',native_login_required:'原生 DSH 登录已失效，请通过原生入口重新登录。',password_required:'请先完成第一步，设置账户密码。',busy:'另一项设置正在保存，请稍后重试。',device_not_found:'该设备已下线，刷新状态即可。'});
  const friendly=code=>typeof code==='string' && Object.hasOwn(messages,code)?messages[code]:'';
  function hostLabel(interfaces,host){const name=interfaces.find(x=>x?.host===host)?.name;return name?`${host} · ${name}`:host;}
  async function request(fetcher, signal, action, fields={}) {
    const opts={method:action?'POST':'GET',signal,mode:'same-origin',credentials:'same-origin',redirect:'error',cache:'no-store',headers:{Accept:'application/json'}};
    if(action){opts.headers['Content-Type']='application/json';opts.body=JSON.stringify({action,...fields});}
    const response=await fetcher('/_vpn-admin',opts);
    if(response.status===403 && !action)return deny;
    const data=await response.json().catch(()=>null);
    if(!response.ok){const code=data?.code || data?.error?.code || data?.error;throw Error(friendly(code) || (action?`操作未完成（HTTP ${response.status}）。请检查配置并刷新状态。`:`无法读取管理状态（HTTP ${response.status}）。请刷新 DSH 原生页面，并确认插件已启用。`));}
    if(!data || typeof data.passwordSet!=='boolean' || !Array.isArray(data.methods)|| !Array.isArray(data.hosts)|| !Array.isArray(data.devices))throw Error('未收到有效的管理状态，请刷新页面并检查插件。');
    // Never retain the raw response, put enrollment secrets in persistent state, or accept remote QR image URLs.
    const {passwordSet,enabled,nativeRemote,methods,devices,hosts,port}=data;
    let flowExtra=null;
    if(action==='feishu-bot-start'){
      const {phase,expiresAt,bindingId}=data.extra||{};if(phase!=='confirm'||!Number.isSafeInteger(expiresAt)||typeof bindingId!=='string'||!bindingId||bindingId.length>512)throw Error('未取得有效的飞书确认信息。');
      flowExtra={phase,expiresAt,bindingId};
    }
    const bot=data.feishuBot&&typeof data.feishuBot.appId==='string'?{appId:String(data.feishuBot.appId)}:null,fs=data.feishu&&['feishu-bot','legacy'].includes(data.feishu.via)?{via:data.feishu.via,stale:data.feishu.stale===true}:null;
    return {state:{passwordSet,routes:routeSnapshot(data.routes),feishuBot:bot,feishu:fs,enabled:!!enabled,nativeRemote:!!nativeRemote,methods,devices,hosts,port,interfaces:Array.isArray(data.interfaces)?data.interfaces:[],lastError:data.lastError?(friendly(data.lastError) || '网关未能启动。请检查所选网卡和端口后重试。'):'',origin:safeOrigin(data.origin),qr:qrImage(data.qr)},
      extra:action==='totp-start'?{qr:qrImage(data.extra?.qr),secret:data.extra?.secret}:action==='recovery'?{codes:data.extra?.codes}:flowExtra};
  }
  // Per mounted panel, never shared with another tab. Only a start response supplies an ID.
  function bindingFlow({rpc,paint,problem,active,visible,now=Date.now,timer=setTimeout,untimer=clearTimeout}) {
    let entry=null, chain=Promise.resolve(), expiry, starting=false, disposed=false;
    const queue=fn=>{const p=chain.then(fn);chain=p.catch(()=>{});return p;};
    const show=e=>{if(!disposed)paint(e?{phase:e.phase,expiresAt:e.expiresAt}:null);};
    const reset=()=>{untimer(expiry);entry=null;show(null);};
    function cancel(reason=''){const e=entry;if(!e)return Promise.resolve();reset();if(reason&&!disposed)problem(reason);
      return queue(()=>rpc('feishu-cancel',{bindingId:e.bindingId})).catch(()=>{}).finally(()=>active(false));}
    // The bot sends the code at start, so there is nothing to poll: only the deadline is watched.
    function schedule(){const e=entry;if(e&&e.expiresAt<=now())cancel('本次验证已过期，请重新开始。');}
    return {schedule,cancel,
      async start(){if(disposed||entry||starting)return;starting=true;active(true);
        try{const {extra}=await queue(()=>rpc('feishu-bot-start',{}));entry={...extra,phase:'confirm'};
          if(disposed){await cancel();return;}show(entry);expiry=timer(()=>cancel('本次验证已过期，请重新开始。'),Math.max(0,entry.expiresAt-now()));schedule();
        }catch(e){if(!disposed)problem(e.message);active(false);}finally{starting=false;}},
      async confirm(code){const e=entry;if(!e||e.phase!=='confirm'||e.saving||disposed)return;if(e.expiresAt<=now()){await cancel('本次验证已过期，请重新开始。');return;}e.saving=true;
        try{const r=await queue(()=>rpc('feishu-confirm',{bindingId:e.bindingId,code}));if(entry!==e||disposed)return;reset();active(false);return r.state;}finally{e.saving=false;}},
      dispose(){disposed=true;untimer(expiry);return cancel();}
    };
  }
  const gatewayAt=(location,info)=>!!info?.origin && location.origin===info.origin;
  if(typeof module!=='undefined' && module.exports && typeof window==='undefined'){module.exports={bindingFlow,request,stage,enableData,gatewayAt,hostLabel,deny};return;}
  window.__ModuleLoader__.load({id:'dsh-plugin-remote-access',factory(require){
    const {createElement:h,Fragment,useState,useEffect,useRef}=require('react');
    const fmt=new Intl.DateTimeFormat(undefined,{dateStyle:'short',timeStyle:'short'});
    const stamp=x=>typeof x==='number' && Number.isFinite(+new Date(x))?fmt.format(x):'—';
    const typography=`
      .vpn-admin{font:var(--dsw-font-s-14)}
      .vpn-admin h2{font:var(--dsw-font-base-strong-16)}
      .vpn-admin :is(h3,summary,strong){font:var(--dsw-font-s-strong-14)}
      .vpn-admin button{font:inherit}
      .vpn-admin .vpn-routes{font-variant-numeric:tabular-nums;max-height:24rem;overflow:auto}
      .vpn-admin .vpn-routes li+li{margin-top:.75rem}
      .vpn-admin :is(code,pre){font-family:var(--ds-font-family-code,monospace);font-size:inherit}
    `;
    const css=`.vpn-admin{max-width:48rem;overflow-wrap:anywhere}.vpn-admin h2,.vpn-admin h3{text-wrap:balance}.vpn-admin details.vpn-step,.vpn-admin .vpn-block{margin:1rem 0;padding:.8rem;border:1px solid currentColor;border-radius:.65rem}.vpn-admin fieldset{min-width:0;border:0;padding:0;margin:0}.vpn-admin summary{cursor:pointer}.vpn-admin label:not(.vpn-consent){display:grid;gap:.25rem;margin:.6rem 0}.vpn-admin input:not([type=checkbox]),.vpn-admin select{max-width:100%;width:min(27rem,100%);font:inherit;box-sizing:border-box;padding:.45rem}.vpn-admin .vpn-consent{display:block;margin:.65rem 0}.vpn-admin button,.vpn-admin summary{touch-action:manipulation;min-height:2.25rem}.vpn-admin button{margin:.25rem .5rem .25rem 0;cursor:pointer}.vpn-admin :focus-visible{outline:2px solid currentColor;outline-offset:2px}.vpn-admin pre{white-space:pre-wrap;overflow-wrap:anywhere;font-variant-numeric:tabular-nums}.vpn-admin img{display:block;max-width:100%;height:auto;image-rendering:pixelated}.vpn-admin .vpn-notice{border-inline-start:3px solid currentColor;padding-inline-start:.7rem}.vpn-admin ul{padding-inline-start:1.5rem}`;
    const button=(text,fn)=>h('button',{type:'button',onClick:fn},text);
    const input=(title,name,attrs={})=>h('label',null,title,h('input',{name,type:'text',required:true,autoComplete:'off',spellCheck:false,...attrs}));
    const code=()=>input('6 位验证码','code',{inputMode:'numeric',pattern:'[0-9]{6}',maxLength:6,autoComplete:'one-time-code'});
    const qr=(src,alt)=>src?h('img',{src,alt,width:160,height:160}):null;
    const confirmAction=prompt=>!prompt || window.confirm(prompt);
    function diagnostics(t,routes){
      const summary=h('summary',null,t('routes'),routes&&` (${routes.entries.length})`);
      if(!routes)return h('details',{className:'vpn-block'},summary,h('p',null,t('unavailable')));
      return h('details',{className:'vpn-block'},summary,
        h('strong',null,t('scope')),
        h('div',null,`${t('conflicts')}: ${routes.conflicts} · ${t('unregistered')}: ${routes.unregistered}`),
        h('div',null,t('hint')),
        !routes.entries.length?h('p',null,t('empty')):h('ul',{className:'vpn-routes',tabIndex:0,'aria-label':t('routes')},routes.entries.map(r=>
          h('li',{key:r.path},
            h('strong',{translate:'no'},r.plugin),` · ${t(r.legacy?'legacy':'dynamic')}`,
            h('div',null,h('code',{translate:'no'},`${r.method} ${r.path}`),' · ',t('marker'),': ',h('code',{translate:'no'},r.marker)),
            h('div',null,`${t('forwarded')}: ${r.forwarded} · ${t('rejected')}: ${r.rejected} · ${t('failed')}: ${r.failed}`),
            r.lastReason&&h('div',null,t('reason'),': ',t(`reason-${r.lastReason}`))))));
    }
    const createPanel=t=>function Panel(){
      const onGateway=gatewayAt(window.location,window.__DSH_PLUGIN_REMOTE_ACCESS_GATEWAY__);
      const [remote,setRemote]=useState(onGateway),[state,update]=useState(null),[busy,setBusy]=useState(''),[message,notice]=useState(''),[error,fail]=useState('');
      const [pending,setPending]=useState(''),[secret,setSecret]=useState(null),[version,reset]=useState(0);
      const control=useRef(null),lock=useRef(false),binding=useRef(null),reserved=useRef(false);
      const [scan,setScan]=useState(null),[scanBusy,setScanBusy]=useState(false);
      useEffect(()=>{
        if(onGateway)return;let mounted=true;
        const flow=bindingFlow({rpc:(a,f)=>request(window.fetch.bind(window),undefined,a,f),visible:()=>!document.hidden,
          active:value=>{if(mounted){reserved.current=value;setScanBusy(value);}},
          paint:e=>{if(mounted){setScan(e);setPending(e?'feishu':'');}},problem:text=>{if(mounted)fail(text);}});
        binding.current=flow;document.addEventListener('visibilitychange',flow.schedule);
        return ()=>{mounted=false;document.removeEventListener('visibilitychange',flow.schedule);binding.current=null;reserved.current=false;flow.dispose();};
      },[onGateway]);
      function clear(){setPending('');setSecret(null);}
      async function run(action,fields={},after){
        if(reserved.current){notice('请先完成或取消当前飞书绑定。');return;}
        if(remote || lock.current || !control.current || control.current.signal.aborted || (action && !state))return;
        const {signal}=control.current; lock.current=true;setBusy(action||'load');fail('');notice('');
        try{
          const result=await request(window.fetch.bind(window),signal,action,fields);if(signal.aborted)return;
          if(result===deny){clear();update(null);setRemote(true);return;}
          update(result.state);if(after)after(result.extra);else if(action){clear();notice('设置已更新。');}
          if(action)reset(x=>x+1);
        }catch(e){if(!signal.aborted)fail(e instanceof TypeError?'无法连接管理服务，请检查网络后重试。':e.message);}
        finally{if(!signal.aborted){lock.current=false;setBusy('');}}
      }
      useEffect(()=>{control.current=new AbortController();lock.current=false;if(!onGateway)run();return ()=>control.current.abort();},[onGateway]);
      useEffect(()=>{if(!secret)return;const t=setTimeout(()=>{setSecret(null);notice('私密信息已从页面清除。');},4*60000);return ()=>clearTimeout(t);},[secret]);
      const submit=(label,fn,...children)=>h('form',{onSubmit:e=>{e.preventDefault();if(lock.current)return;const data=new FormData(e.currentTarget);fail('');try{fn(Object.fromEntries(data));}catch(err){fail(err.message);}}},...children,h('button',{type:'submit'},label));
      const step=(n,title,done,...children)=>h('details',{className:'vpn-step',key:`${n}:${focus}:${pending}`,open:focus===n || (n===2 && !!pending)},h('summary',null,`${n}. ${title} · ${done?'已完成':'待配置'}`),...children);
      const common=h(Fragment,null,h('style',null,typography),h('h2',null,t('title')));
      if(remote)return h('section',{className:'vpn-admin'},common,h('p',null,'当前通过远程网关访问。账户、验证方式和网关只能在 DSH 原生入口管理。'),h('a',{href:'/_vpn/devices'},'管理我的登录设备'));
      const feedback=h('div',null,h('p',{role:'status','aria-live':'polite'},busy?'正在处理…':message),error&&h('p',{className:'vpn-notice',role:'alert'},error));
      if(!state)return h('section',{className:'vpn-admin'},common,feedback,!busy&&button('重新读取状态',()=>run()));
      const focus=stage(state),{methods,devices,hosts}=state;
      const bound=m=>methods.includes(m)?'已绑定':'未绑定';
      const showEntry=state.enabled&&state.origin;
      const confirmBind=(method,fields)=>{if(confirmAction('确认绑定后，所有远程设备需要重新登录。继续吗？'))run(method+'-confirm',fields);};
      return h('section',{className:'vpn-admin'},h('style',null,css),common,
        h('p',null,focus===4?'远程登录已启用。VPN 内的设备可用密码和第二因子登录。':`首次设置：共 3 步，下一步是${['','设置密码','绑定第二因子','启用网关'][focus]}。`),feedback,
        h('fieldset',{disabled:!!busy,'aria-busy':!!busy},
          step(1,'账户密码',state.passwordSet,h('p',null,'这是这台 DSH 的单账户密码，与模型供应商账号无关。'),
            submit(state.passwordSet?'重设密码':'设置密码',({password,repeat})=>{if(password!==repeat)throw Error('两次输入的密码不一致，请重新确认。');if(!state.passwordSet || confirmAction('重设密码会让所有远程设备下线，继续吗？'))run('password',{password});},
              h('div',{key:'pw'+version},input('新密码（至少 12 个字符）','password',{type:'password',autoComplete:'new-password',minLength:12}),input('再次输入新密码','repeat',{type:'password',autoComplete:'new-password',minLength:12})))),
          step(2,'第二因子',focus>2,!state.passwordSet?h('p',null,'请先完成第一步，然后在这里选择验证器或飞书。'):h('div',null,h('p',null,'至少绑定一种。可同时绑定两种，登录时任选一种。'),
            h('h3',null,`验证器动态码 · ${bound('totp')}`),
            pending!=='totp'&&button('使用验证器绑定',()=>run('totp-start',{},extra=>{setSecret(extra);setPending('totp');notice('请扫码或手工输入密钥，再输入动态码。');})),
            pending==='totp'&&h('div',null,h('p',null,'请在私人屏幕上使用验证器扫码。勿截图分享。'),qr(secret?.qr,'添加验证器账户的私密二维码'),secret?.secret&&h('details',null,h('summary',null,'显示手工输入密钥'),h('code',{translate:'no'},secret.secret)),submit('确认绑定验证器',f=>confirmBind('totp',f),code()),button('取消绑定并清除显示',clear)),
            h('h3',null,`飞书私聊验证码 · ${bound('feishu')}`),
            state.feishu?.via==='legacy'&&h('p',{className:'vpn-notice'},'当前飞书验证方式仍使用旧版自带的机器人凭据。建议改为通过飞书机器人验证，完成后旧凭据会被替换。'),
            state.feishu?.stale&&h('p',{className:'vpn-notice',role:'alert'},'飞书机器人已换绑或解绑，现有飞书验证方式无法发送验证码，请重新验证。'),
            !state.feishuBot?h('p',null,'请先在「设置 → 飞书机器人」扫码绑定机器人，再回到这里验证。'):!scan?h('button',{type:'button',disabled:scanBusy||!!busy,onClick:()=>{if(lock.current||reserved.current)return;clear();fail('');notice('');binding.current?.start();}},scanBusy?'正在处理…':`${state.feishu?'重新':''}通过飞书机器人绑定（${state.feishuBot.appId}）`):h('div',null,
               h('p',{role:'status'},'验证码已发至飞书机器人的私聊。请在本页面输入验证码。'),h('p',null,`本次验证截止：${stamp(scan.expiresAt)}`),
               submit('确认绑定飞书',async({code})=>{if(!confirmAction('确认绑定后，所有远程设备需要重新登录。继续吗？'))return;setBusy('confirm');try{const s=await binding.current?.confirm(code);if(s){update(s);notice('飞书验证方式已绑定。');}}catch(e){fail(e.message);}finally{setBusy('');}},code()),
               button('取消本次验证',()=>{binding.current?.cancel();notice('已取消本次验证。');})))),
          step(3,'VPN 网关',state.enabled,h('p',null,'仅为本人设备启用。请选择主机的 VPN 网卡（例如 tun0、tailscale0），而非客户端地址。HTTP 入口依赖 VPN 保护传输。'),state.lastError&&h('p',{role:'alert'},state.lastError),
            state.enabled?h('div',null,showEntry&&h('p',null,h('a',{href:state.origin,rel:'noreferrer'},state.origin)),qr(state.qr,'网关访问地址二维码（不含凭证）'),state.nativeRemote&&h('p',{className:'vpn-notice'},'旧远程原生入口仍可凭原生凭证访问，不强制二次验证。'),button('停用网关',()=>{if(confirmAction('停用后，远程设备将无法通过此网关访问。继续吗？'))run('disable');})):
            focus<3?h('p',null,'请先完成密码和第二因子设置。'):!hosts.length?h('p',null,'未发现可用的私有 IP。请连接主机 VPN 网卡，再刷新状态。'):
            submit('启用 VPN 网关',({host,port,allow})=>run('enable',enableData(state,host,port,allow==='yes')),h('label',null,'VPN 监听 IP',h('select',{name:'host',required:true,defaultValue:''},h('option',{value:'',disabled:true},'请选择 VPN 网卡地址'),...hosts.map(v=>h('option',{key:v,value:v},hostLabel(state.interfaces,v))))),input('监听端口','port',{type:'number',inputMode:'numeric',defaultValue:state.port||7892,min:1,max:65535}),
              state.nativeRemote&&h('label',{className:'vpn-consent'},h('input',{type:'checkbox',name:'allow',value:'yes',required:true}),' 我知悉并同意保留旧远程原生入口：旧入口仍可凭原生凭证访问，不强制二次验证。'))),
          focus>2&&h('div',{className:'vpn-block'},h('h3',null,'一次性恢复码'),h('p',null,'在无法使用验证器或飞书时，使用密码和一个恢复码登录。'),button('生成新的恢复码',()=>{if(confirmAction('生成新码会立即替换全部旧恢复码。准备好离线保存了吗？'))run('recovery',{},extra=>{setPending('');setSecret(extra);notice('恢复码已生成，请在私人环境展开并离线保存。');});}),Array.isArray(secret?.codes)&&h('div',null,h('details',null,h('summary',null,'显示本次恢复码'),h('pre',{translate:'no'},secret.codes.join('\n'))),button('已保存，清除显示',clear))),
          h('div',{className:'vpn-block'},h('h3',null,`已登录设备（${devices.length}）`),!devices.length?h('p',null,'暂无已登录设备。'):h('ul',null,...devices.map(d=>h('li',{key:d.id},h('strong',null,d.label||'未命名设备'),h('p',null,`最近使用：${stamp(d.lastSeenAt??d.createdAt)}　到期：${stamp(d.expiresAt)}`),button('下线此设备',()=>{if(confirmAction(`让“${d.label||'未命名设备'}”下线？它需要重新验证。`))run('revoke',{id:d.id});}))))),
          diagnostics(t,state.routes),button(t('refresh'),()=>run())));
    };
    return {inject:['slots','locale'],apply(ctx){
      if(window.isSecureContext && gatewayAt(window.location,window.__DSH_PLUGIN_REMOTE_ACCESS_GATEWAY__) && navigator.serviceWorker){
        const sw=navigator.serviceWorker;
        sw.getRegistration('/').then(existing=>{if(!existing)return sw.register('/dsh-install-sw.js',{scope:'/'});}).catch(()=>{});
      }
      ctx.effect(()=>ctx.locale.register(id,copy));
      const t=ctx.locale.bind(id);
      ctx.effect(()=>ctx.slots.inject('settings.section',()=>ctx.slots.register({name:'settings.section',id,order:28,label:()=>t('title')},createPanel(t))));
    }};
  }});
})();
