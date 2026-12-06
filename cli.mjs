#!/usr/bin/env node
import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { openAuth } from './auth.mjs';

const usage=`本机管理（状态目录：DSH_REMOTE_ACCESS_DIR，默认 ~/.dsh/remote-access；兼容旧的 DSH_VPN_LOGIN_DIR）
node cli.mjs password          设置或重置密码，撤销所有设备
node cli.mjs totp-bind         显示密钥，输入验证器动态码确认绑定
node cli.mjs feishu-bind       绑定已有飞书机器人：按提示输入 App ID / App Secret 与本人 open_id，用私聊验证码确认
node cli.mjs recovery          生成或替换十个一次性恢复码
node cli.mjs status            查看已绑定因子
node cli.mjs devices           列出设备
node cli.mjs revoke <id>       撤销单台设备
node cli.mjs revoke-all        撤销全部设备及登录挑战`;
const [cmd,id]=process.argv.slice(2);
async function prompt(label,hidden=false){
  if(!process.stdin.isTTY||!process.stderr.isTTY)throw Error('需要交互式本机终端');
  const output=new Writable({write(chunk,enc,cb){if(!hidden)process.stderr.write(chunk,enc);cb();}});
  const rl=createInterface({input:process.stdin,output,terminal:true,historySize:0});
  const controller=new AbortController();rl.once('SIGINT',()=>controller.abort());
  try{process.stderr.write(label);return await rl.question('',{signal:controller.signal});}
  finally{rl.close();if(hidden)process.stderr.write('\n');}
}
// Binding an existing bot. Every step says what to enter and where to get it,
// so the prompt in front of you is self-contained. Secrets are never echoed,
// and nothing reaches stdout unless all three streams are a terminal.
const bindFailures={
  invalid_feishu_config:'参数格式不正确，请按提示重新输入。',
  feishu_credentials_rejected:'飞书拒绝了应用凭据。请核对：App ID 与 App Secret 来自同一个应用；Secret 在开放平台被重置后旧值立即失效；应用未被删除或停用。',
  feishu_unavailable:'无法访问飞书接口（open.feishu.cn）。请检查本机网络、代理或 DNS 后重试。',
  feishu_message_rejected:'凭据有效，但机器人无法向你私聊发送消息。常见原因：open_id 不是该应用视角的值；应用未开启「机器人」能力或未发布版本；应用缺少给用户发消息的权限（im:message:send_as_bot）；你不在应用的可用范围内。',
};
const say=console.log;
function requireInteractive(){
  if(!process.stdin.isTTY||!process.stdout.isTTY||!process.stderr.isTTY)throw Error('绑定需要交互式本机终端（stdin、stdout、stderr 均为 TTY），不能通过管道或非交互 shell 运行。');
}
async function ask(label,pattern,hint,hidden=false){
  for(let tries=0;tries<3;tries++){
    const value=(await prompt(label,hidden)).trim();
    if(pattern.test(value))return value;
    say(`  ✗ ${hint}`);
  }
  throw Error('多次输入格式不正确，已取消绑定。');
}
async function feishuBind(a){
  requireInteractive();
  say('把一个已有的飞书机器人绑定为 DSH 的飞书机器人：共输入 3 项信息，再用机器人私聊收到的 6 位验证码确认。');
  say('');
  say('[1/3] 机器人 App ID');
  say('  要输入什么：该飞书应用在开放平台的 App ID，形如 cli_ 开头（例：cli_a1b2c3d4e5f67890）。');
  say('  从哪里取：https://open.feishu.cn/app → 该机器人应用 → 「凭证与基础信息」→ App ID。');
  const appId=await ask('请输入 App ID：',/^cli_[A-Za-z0-9_-]{1,64}$/,'App ID 应以 cli_ 开头，只含字母、数字、下划线或短横线。');
  say('');
  say('[2/3] 机器人 App Secret');
  say('  要输入什么：同一个应用的 App Secret（一长串字母数字），必须与上一步的 App ID 属于同一个应用；在开放平台重置过 Secret 时请用新值。');
  say('  从哪里取：同一页面「凭证与基础信息」→ App Secret → 复制。');
  say('  输入时不回显：直接粘贴后回车即可，屏幕上不会出现字符。');
  const appSecret=await ask('请输入 App Secret：',/^[\x21-\x7e]{1,512}$/,'App Secret 不能为空，也不能含空格或非 ASCII 字符。',true);
  say('');
  say('[3/3] 你本人的 open_id');
  say('  要输入什么：飞书里你本人对「这个应用」的标识，形如 ou_ 开头（例：ou_1a2b3c4d5e6f）。同一个用户在不同应用中的 open_id 不同，所以必须按下面的方法、在这个应用下取。');
  say('  从哪里取（官方推荐）：打开 https://open.feishu.cn/api-explorer ，选择该机器人应用，找到「发送消息」接口 → 在「查询参数」页签把 user_id_type 设为 open_id → 点「快速复制 open_id」→ 搜索并选中你本人 → 点「复制成员 ID」。');
  say('  备选：在同一调试台调用「通过手机号或邮箱获取用户 ID」（需开通 contact:user.id:readonly 权限），查询参数 user_id_type=open_id，请求体填你的邮箱或手机号，返回的 user_id 就是 open_id。');
  say('  官方说明：https://open.feishu.cn/document/faq/trouble-shooting/how-to-obtain-openid');
  const openId=await ask('请输入 open_id：',/^ou_[A-Za-z0-9_-]{1,64}$/,'open_id 应以 ou_ 开头，只含字母、数字、下划线或短横线，且必须是该应用视角的值。');
  say('');
  say('[验证] 正在校验应用凭据，并向机器人私聊发送绑定验证码…');
  try{await a.startFeishu({appId,appSecret,openId});}
  catch(e){
    say(`✗ ${bindFailures[e.code]??'绑定失败：'+(e.code??e.message)}${e.detail?`（飞书返回：${e.detail}）`:''}`);
    throw Error('未完成绑定，请按上面的提示核对后重试。');
  }
  say('✓ 凭据有效，验证码已发送。');
  say('  要输入什么：私聊里「DSH 绑定飞书验证码：XXXXXX」中的 6 位数字（3 分钟内有效，请勿转发）。');
  say('  从哪里看：飞书 → 这个机器人的私聊 → 最新一条消息。输入时不回显。');
  for(let tries=0;tries<5;tries++){
    const code=(await prompt('请输入 6 位绑定码：',true)).trim();
    if(!/^\d{6}$/.test(code)){say('  ✗ 验证码应为 6 位数字。');continue;}
    try{a.confirmFeishu(code);}catch{say('  ✗ 验证码不正确或已过期（3 分钟）。过期请重新运行本命令获取新码。');continue;}
    say(`✓ 飞书机器人已绑定：App ID ${appId}，通知对象 ${openId}。`);
    say('下一步：设置 → 飞书会话 → 点「复用」恢复聊天；设置 → 远程访问 → 设置密码并启用网关。');
    return;
  }
  throw Error('未完成绑定：验证码多次不正确或已过期，请重新运行本命令。');
}
async function main(){
  if(!cmd||['help','--help','-h'].includes(cmd)){console.log(usage);return;}
  const a=openAuth();try{switch(cmd){
  case 'password':{const p=await prompt('新密码（至少 12 字符）：',true);if(p!==await prompt('重复新密码：',true))throw Error('两次输入不一致');await a.setPassword(p);break;}
  case 'totp-bind':{if(!process.stdin.isTTY||!process.stdout.isTTY||!process.stderr.isTTY)throw Error('绑定二维码仅能在交互式终端显示');const {default:qr}=await import('qrcode-generator');const t=a.startTotp();const q=qr(0,'M');q.addData(t.uri);q.make();console.log(q.createASCII(1,2));console.log('使用验证器扫码，或手工添加 DSH:owner（按时间，6 位，30 秒），密钥：'+t.secret);a.confirmTotp((await prompt('输入新动态码：',true)).trim());break;}
  case 'feishu-bind':await feishuBind(a);break;
  case 'recovery':if(!process.stdout.isTTY)throw Error('请在本机交互式终端显示恢复码');console.log('旧恢复码已作废；请离线保存：\n'+a.makeRecoveryCodes().join('\n'));return;
  case 'status':console.log(JSON.stringify(a.status(),null,2));return;
  case 'devices':console.log(JSON.stringify(a.listDevices(),null,2));return;
  case 'revoke':if(!id||!a.revokeDevice(id))throw Error('未找到设备');break;
  case 'revoke-all':a.revokeAll();break;
  default:throw Error(usage);
  }console.log('已完成。');}finally{a.close();}
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
