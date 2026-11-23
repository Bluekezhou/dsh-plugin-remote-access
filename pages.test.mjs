import test from 'node:test';
import assert from 'node:assert/strict';
import { loginPage, factorPage, devicesPage } from './pages.mjs';

function forms(html) {
  return [...html.matchAll(/<form method="post" action="([^"]+)">([\s\S]*?)<\/form>/g)].map(([, action, body]) => ({ action, body, fields: [...body.matchAll(/\bname="([^"]+)"/g)].map(m => m[1]) }));
}
const methods = ['totp', 'feishu', 'recovery'];
const devices = [{ id: 'current', label: '手机', createdAt: 0, expiresAt: 86400000 }, { id: 'old', label: '', createdAt: undefined, expiresAt: 'invalid' }];

test('中文响应式页面可键盘操作，无 JS 或外部资源', () => {
  for (const html of [loginPage(), factorPage({ methods }), devicesPage({ devices, currentId: 'current' })]) {
    assert.match(html, /lang="zh-CN"/); assert.match(html, /width=device-width/); assert.match(html, /:focus-visible/);
    assert.doesNotMatch(html, /<script|\son\w+=|\ssrc=|\burl\(|<link\b|user-scalable=no/i);
    for (const tag of html.matchAll(/(?:href|action)="([^"]+)"/g)) assert.match(tag[1], /^(?:\/(?!\/)|#)/);
  }
});
test('密码表单不传挑战 ID；错误消息按文本输出', () => {
  const html = loginPage({ message: '<img src=x onerror=1>' });
  assert.match(html, /&lt;img src=x onerror=1&gt;/);
  const [form] = forms(html); assert.equal(form.action, '/_vpn/login'); assert.deepEqual(form.fields, ['password']);
  assert.match(form.body, /type="password" autocomplete="current-password" required/);
});
test('发送飞书表单无字段，验证表单包含约定的枚举与可选字段', () => {
  const [send, verify] = forms(factorPage({ methods: [...methods, 'unknown'] }));
  assert.deepEqual([send.action, send.fields], ['/_vpn/send', []]); assert.equal(verify.action, '/_vpn/verify');
  assert.deepEqual(verify.fields, ['method', 'code', 'label', 'remember']);
  assert.deepEqual([...verify.body.matchAll(/<option value="(\w+)">/g)].map(m => m[1]), methods);
  assert.match(verify.body, /name="remember" value="1">/); assert.doesNotMatch(verify.body, /pattern=|unknown|checked/);
});
test('只显示已启用方式；恢复码允许粘贴字母，未配置时不发起验证', () => {
  for (const method of methods) {
    const result = forms(factorPage({ methods: [method] }));
    assert.equal(result.length, method === 'feishu' ? 2 : 1);
    assert.ok(result.at(-1).body.includes(`name="method" value="${method}"`));
    assert.equal(result.at(-1).body.includes('inputmode="numeric"'), method !== 'recovery');
  }
  assert.match(factorPage({ methods, selectedMethod: 'feishu' }), /<option value="feishu" selected>/);
  assert.equal(forms(factorPage({ methods: [] })).length, 0);
});
test('设备区分当前设备；撤销需展开确认；登出无字段', () => {
  const html = devicesPage({ devices, currentId: 'current', publicOrigin: 'https://example.test/foo?token=neverOutput' });
  assert.match(html, /当前设备/); assert.match(html, /未命名设备/); assert.match(html, /未知/);
  assert.match(html, /1970-01-01T00:00:00.000Z/); assert.match(html, />https:\/\/example.test</); assert.doesNotMatch(html, /neverOutput/);
  const [revoke, logout] = forms(html); assert.deepEqual([revoke.action, revoke.fields], ['/_vpn/revoke', ['id']]); assert.match(revoke.body, /value="old"/);
  assert.match(html, /<details><summary>管理此设备<\/summary><form/); assert.deepEqual([logout.action, logout.fields], ['/_vpn/logout', []]);
});
test('不渲染非法地址，设备名、撤销标识和消息无法插入标签', () => {
  const html = devicesPage({ devices: [{ id: '\" onclick=\"x', label: '</strong><script>' }], message: '<b>', publicOrigin: 'javascript:alert(1)' });
  assert.doesNotMatch(html, /<script|javascript:|value="" onclick=/); assert.match(html, /&lt;script&gt;/); assert.match(html, /value="&quot; onclick=&quot;x"/); assert.match(html, /&lt;b&gt;/);
  assert.doesNotMatch(devicesPage({ publicOrigin: 'http://user:secret@host/' }), /user:secret/); assert.match(devicesPage(), /暂无登录设备/);
});
