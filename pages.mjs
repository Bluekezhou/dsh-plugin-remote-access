// Server-rendered pages. Neither credentials nor challenge identifiers belong in HTML.
const entities = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => entities[c]);
const style = `
:root{color-scheme:light;font:100%/1.6 system-ui,sans-serif;color:#162d2c;background:#edf4f2}
*{box-sizing:border-box}body{margin:0;padding:clamp(.75rem,4vw,3rem)}main{margin:auto;max-width:35rem;padding:clamp(1rem,4vw,2.5rem);background:#fff;border:1px solid #bfd2cc;border-radius:1rem;overflow-wrap:anywhere}h1,h2,p,ul{margin:0 0 .8rem}h1{line-height:1.2;text-wrap:balance}h2{font-size:1.125rem;margin-top:1.4rem}.eyebrow{color:#255f50;font-weight:650;letter-spacing:.04em}.hint,small{color:#46605a}.notice{border-inline-start:4px solid #986715;background:#fff5db;padding:.65rem 1rem}form{margin:.85rem 0}label:not(.check){display:block;margin:.75rem 0 .25rem;font-weight:600}button,input,select{font:inherit;max-width:100%;touch-action:manipulation}input:not([type=checkbox]),select{width:100%;border:1px solid #6d827c;border-radius:.45rem;padding:.6rem;background:white;color:#162d2c}button,summary,a{touch-action:manipulation}button{min-height:44px;border:0;border-radius:.5rem;padding:.5rem 1rem;background:#145940;color:white;font-weight:600;cursor:pointer}button:hover{background:#0b412f}.quiet{color:#273f36;background:#e4efea}.quiet:hover{background:#ccded5}.danger{background:#8d3328}.danger:hover{background:#69261e}a,summary{color:#145940}a:hover,summary:hover{text-decoration:underline}.check,summary{min-height:44px;padding:.55rem 0;cursor:pointer}.check{display:flex;gap:.6rem;align-items:center}.check input{width:1.2rem;height:1.2rem}button[type=submit]{margin-top:.4rem}:focus-visible{outline:3px solid #075eba;outline-offset:3px}.skip:not(:focus){position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden}.devices{padding:0;list-style:none}.devices li{padding:.85rem 0;border-bottom:1px solid #d3e1dc;content-visibility:auto}time{font-variant-numeric:tabular-nums}.tag{font-size:.8rem;border-radius:1rem;background:#d9eee3;padding:.15rem .55rem;color:#1b533a}details form{margin:.2rem 0 .6rem}footer{border-top:1px solid #d3e1dc;margin-top:1.25rem;padding-top:.8rem}`;

function page(title, section, message, content) {
  return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="theme-color" content="#edf4f2"><meta name="referrer" content="same-origin"><title>${title} · DSH</title><style>${style}</style></head><body><a class="skip" href="#main">跳到主要内容</a><main id="main"><p class="eyebrow"><span translate="no">DSH</span> · ${section}</p><h1>${title}</h1>${message ? `<p class="notice" role="status">${esc(message)}</p>` : ''}${content}</main></body></html>`;
}

export function loginPage({ message = '' } = {}) {
  return page('登录工作区', '远程访问 · 1 / 2', message, `<p class="hint">请保持 VPN 连接。先输入密码，再完成双因子验证。</p><form method="post" action="/_vpn/login"><label for="password">工作区密码</label><input id="password" name="password" type="password" autocomplete="current-password" required><button type="submit">验证密码</button></form>`);
}

const factors = { totp: '验证器动态码', feishu: '飞书验证码', recovery: '一次性恢复码' };
export function factorPage({ methods = [], message = '', selectedMethod } = {}) {
  const choices = Object.keys(factors).filter(key => methods.includes(key));
  const send = choices.includes('feishu') ? `<form method="post" action="/_vpn/send"><button class="quiet" type="submit">发送飞书验证码</button></form>` : '';
  const selector = choices.length === 1 ? `<p>验证方式：${factors[choices[0]]}</p><input type="hidden" name="method" value="${choices[0]}">` : `<label for="method">验证方式</label><select id="method" name="method">${choices.map(m => `<option value="${m}"${m === selectedMethod ? ' selected' : ''}>${factors[m]}</option>`).join('')}</select>`;
  // Recovery codes may contain letters; don't force a numeric keyboard when they're available.
  const inputHints = choices.includes('recovery') ? '' : ' inputmode="numeric" pattern="[0-9]{6}" maxlength="6"';
  return page('验证你的身份', '远程访问 · 2 / 2', message, choices.length ? `${send}<form method="post" action="/_vpn/verify">${selector}<label for="code">验证码或恢复码</label><input id="code" name="code" type="text" autocomplete="one-time-code" autocapitalize="none" spellcheck="false"${inputHints} required><label for="label">设备名称（选填）</label><input id="label" name="label" autocomplete="off" placeholder="例如：我的手机…"><label class="check"><input type="checkbox" name="remember" value="1">记住这台私人设备</label><button type="submit">验证并登录</button></form>` : '<p>没有可用的验证方式。请在主机上配置双因子验证后重新登录。</p>');
}

function originText(value) {
  try { const u = new URL(value); return /^https?:$/.test(u.protocol) && !u.username && !u.password ? u.origin : ''; } catch { return ''; }
}
const fmt = new Intl.DateTimeFormat('zh-CN', { timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short' });
function stamp(value) {
  if (value == null || value === '') return '未知';
  const d = new Date(value);
  return Number.isFinite(+d) ? `<time datetime="${d.toISOString()}">${esc(fmt.format(d))} UTC</time>` : '未知';
}
export function devicesPage({ devices = [], currentId, publicOrigin, message = '' } = {}) {
  const origin = originText(publicOrigin);
  const items = devices.map(({ id, label, createdAt, lastSeenAt, expiresAt }) => {
    const current = id === currentId;
    return `<li><strong>${esc(label || '未命名设备')}</strong> ${current ? '<span class="tag">当前设备</span>' : ''}<br><small>登录：${stamp(createdAt)}<br>最近使用：${stamp(lastSeenAt ?? createdAt)}<br>到期：${stamp(expiresAt)}</small>${current ? '' : `<details><summary>管理此设备</summary><form method="post" action="/_vpn/revoke"><input type="hidden" name="id" value="${esc(id)}"><p>下线后，这台设备需要重新验证才能访问。</p><button class="danger" type="submit">确认下线此设备</button></form></details>`}</li>`;
  }).join('');
  return page('登录设备', '远程访问', message, `<p class="hint">在这里查看登录记录，或让不再使用的设备下线。</p>${origin ? `<h2>其他设备的访问地址</h2><p>连接 VPN 后，在浏览器中打开：<br><code translate="no">${esc(origin)}</code></p>` : ''}<h2>设备列表</h2>${items ? `<ul class="devices">${items}</ul>` : '<p>暂无登录设备。</p>'}<footer><a href="/">返回工作区</a><form method="post" action="/_vpn/logout"><button class="quiet" type="submit">退出当前设备</button></form></footer>`);
}
