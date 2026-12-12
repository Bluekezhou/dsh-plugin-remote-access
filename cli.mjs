#!/usr/bin/env node
import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import { openAuth } from './auth.mjs';

const usage=`本机管理（状态目录：DSH_REMOTE_ACCESS_DIR，默认 ~/.dsh/remote-access；兼容旧的 DSH_VPN_LOGIN_DIR）
node cli.mjs password          设置或重置密码，撤销所有设备
node cli.mjs totp-bind         显示密钥，输入验证器动态码确认绑定
node cli.mjs feishu-bind       （已移至网页）飞书验证方式改由 DSH 飞书机器人提供，请在原生入口的设置页绑定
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
// Feishu credentials now belong to dsh-plugin-feishu-bot (DSH credential store), which this
// out-of-process CLI cannot reach. Binding happens in the native web settings instead.
function feishuBind(){
  throw Error('飞书验证方式已改由「DSH 飞书机器人」插件统一提供，命令行不再保存飞书凭据。\n请在 DSH 原生网页：设置 → 飞书机器人 扫码绑定机器人，再到 设置 → 远程访问 → 第二因子 点「通过 DSH 飞书机器人绑定」。');
}
async function main(){
  if(!cmd||['help','--help','-h'].includes(cmd)){console.log(usage);return;}
  const a=openAuth();try{switch(cmd){
  case 'password':{const p=await prompt('新密码（至少 12 字符）：',true);if(p!==await prompt('重复新密码：',true))throw Error('两次输入不一致');await a.setPassword(p);break;}
  case 'totp-bind':{if(!process.stdin.isTTY||!process.stdout.isTTY||!process.stderr.isTTY)throw Error('绑定二维码仅能在交互式终端显示');const {default:qr}=await import('qrcode-generator');const t=a.startTotp();const q=qr(0,'M');q.addData(t.uri);q.make();console.log(q.createASCII(1,2));console.log('使用验证器扫码，或手工添加 DSH:owner（按时间，6 位，30 秒），密钥：'+t.secret);a.confirmTotp((await prompt('输入新动态码：',true)).trim());break;}
  case 'feishu-bind':feishuBind();break;
  case 'recovery':if(!process.stdout.isTTY)throw Error('请在本机交互式终端显示恢复码');console.log('旧恢复码已作废；请离线保存：\n'+a.makeRecoveryCodes().join('\n'));return;
  case 'status':console.log(JSON.stringify(a.status(),null,2));return;
  case 'devices':console.log(JSON.stringify(a.listDevices(),null,2));return;
  case 'revoke':if(!id||!a.revokeDevice(id))throw Error('未找到设备');break;
  case 'revoke-all':a.revokeAll();break;
  default:throw Error(usage);
  }console.log('已完成。');}finally{a.close();}
}
main().catch(e=>{console.error(e.message);process.exitCode=1;});
