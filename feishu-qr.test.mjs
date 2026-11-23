import test from 'node:test';
import assert from 'node:assert/strict';
import {createFeishuQR} from './feishu-qr.mjs';
const begin={device_code:'private_device',verification_uri_complete:'https://open.feishu.cn/device?user_code=public',interval:1,expires_in:100};
const ready={client_id:'cli_example',client_secret:'example-secret',user_info:{open_id:'ou_example',tenant_brand:'feishu'}};
const resp=(x,status=200)=>Response.json(x,{status});
function fixture(...answers){let time=100000;const calls=[];return {calls,tick(ms){time+=ms;},q:createFeishuQR({now:()=>time,fetchImpl:async(url,opt)=>{calls.push({url,opt});const item=answers.shift();assert.ok(item);return typeof item==='function'?item():item;}})};}
const fails=(p,code)=>assert.rejects(p,{code:'feishu_qr_'+code});
test('PersonalAgent forms, no callbacks, rate-limited HTTP 400 pending/slow_down, one-shot owner credentials',async()=>{
 const {calls,tick,q}=fixture(resp(begin),resp({error:'authorization_pending'},400),resp({error:'slow_down'},400),resp(ready));
 const start=await q.start();assert.equal(start.expiresAt,200000);assert.ok(!JSON.stringify(start).includes('private_device'));assert.equal(new URL(start.url).searchParams.get('user_code'),'public');
 assert.equal(calls[0].url,'https://accounts.feishu.cn/oauth/v1/app/registration');assert.equal(calls[0].opt.redirect,'error');assert.deepEqual(Object.fromEntries(calls[0].opt.body),{action:'begin',archetype:'PersonalAgent',auth_method:'client_secret',request_user_info:'open_id'});
 await fails(q.start(),'rate_limited');assert.equal((await q.poll()).status,'pending');assert.equal(calls.length,1);
 tick(1000);await q.poll();tick(1000);assert.equal((await q.poll()).retryAfterMs,6000);tick(5999);await q.poll();assert.equal(calls.length,3);tick(1);
 assert.deepEqual(await q.poll(),{status:'ready',credentials:{appId:ready.client_id,appSecret:ready.client_secret,openId:ready.user_info.open_id}});assert.deepEqual(Object.fromEntries(calls[3].opt.body),{action:'poll',device_code:begin.device_code});await fails(q.poll(),'inactive');
});
test('expiry and cancel; stale poll cannot claim the replacement scan',async()=>{
 let complete;const {q,tick}=fixture(resp(begin),()=>new Promise(r=>{complete=r;}),resp(begin));await q.start();tick(3100);const first=q.poll();const denied=fails(first,'replaced');const next=await q.start();await denied;complete(resp(ready));assert.ok(next.url);tick(101000);await fails(q.poll(),'expired');q.cancel();await fails(q.poll(),'inactive');
});
test('invalid links rejected without disclosure',async()=>{for(const verification_uri_complete of ['http://open.feishu.cn/','https://feishu.cn.evil.test/','https://x.feishu.cn/?token=bad','https://x.feishu.cn/?c=private%5fdevice','https://x@open.feishu.cn/','https://open.feishu.cn:90/']){const {q}=fixture(resp({...begin,verification_uri_complete}));await fails(q.start(),'protocol');}});
test('redaction, typed complete credentials, no mixed outcomes or other brand',async()=>{for(const [body,error] of [[{client_id:'cli_partial'},'protocol'],[{...ready,error:'authorization_pending'},'protocol'],[{...ready,user_info:{}},'protocol'],[{error:'access_denied'},'denied'],[{error:'expired_token'},'expired'],[{error:'very private error'},'protocol'],[{...ready,user_info:{open_id:'ou_lark',tenant_brand:'lark'}},'lark_unsupported']]){const {q,tick}=fixture(resp(begin),resp(body));await q.start();tick(1000);await fails(q.poll(),error);await fails(q.poll(),'inactive');}});
test('bounded bodies; transport errors retry at most 4 times without echoing provider',async()=>{const bad=fixture(new Response('x'.repeat(65537)));await fails(bad.q.start(),'protocol');const {q,tick}=fixture(resp(begin),...Array.from({length:5},()=>()=>{throw Error('do not expose');}));await q.start();for(let i=0;i<4;i++){tick(1000);assert.equal((await q.poll()).status,'pending');}tick(1000);await fails(q.poll(),'unavailable');});
test('request timeout even if fetch ignores abort',async()=>{const stay=setInterval(()=>{},500);try{const q=createFeishuQR({timeoutMs:10,fetchImpl:()=>new Promise(()=>{})});await fails(q.start(),'unavailable');}finally{clearInterval(stay);}});
