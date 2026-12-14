import {createRoutes} from './routes.mjs';
import http from 'node:http';
import { createHash } from 'node:crypto';
import { isIP, connect } from 'node:net';
import { networkInterfaces } from 'node:os';

// The public listener owns device credentials; never forward arbitrary browser headers.
const requestFields = ['accept', 'accept-encoding', 'accept-language', 'content-type', 'content-length', 'range', 'if-range', 'if-none-match', 'if-modified-since', 'last-event-id'];
const responseFields = ['content-type', 'content-length', 'content-encoding', 'content-range', 'accept-ranges', 'content-disposition', 'etag', 'last-modified', 'vary', 'content-security-policy', 'cross-origin-opener-policy', 'cross-origin-embedder-policy', 'cross-origin-resource-policy', 'x-content-type-options', 'x-frame-options'];
const pick = (h, names) => Object.fromEntries(names.filter(k => typeof h[k] === 'string').map(k => [k, h[k]]));
function fail(code) { throw Object.assign(new Error('proxy rejected request'), { proxyCode: code }); }
function target(raw) {
  if (typeof raw !== 'string' || !raw.startsWith('/') || /[\\#\x00-\x20\x7f]/.test(raw)) fail(400);
  const path = raw.split('?')[0];
  if (path.includes('//') || /%(?:2f|5c|25|00|3f|23)/i.test(path)) fail(400);
  let decoded;
  try { decoded = decodeURIComponent(path); } catch { fail(400); }
  if (/[\x00-\x1f\x7f]/.test(decoded) || decoded.split('/').some(s => s === '..' || s === '.')) fail(400);
  const url = new URL(raw, 'http://proxy.invalid');
  // Native-only login, pairing and owner RPCs can issue reusable Host access.
  if (/^\/(?:(?:connect|pairing|api\/remoteConnection)(?:\/|$)|_vpn-admin)/i.test(decoded) ||
      (decoded === '/' && url.searchParams.has('login')) ||
      [...url.searchParams.keys()].some(k => k.toLowerCase() === 'token')) fail(403);
  return raw;
}
function origin(value, publicSide=false) {
  const u = new URL(value);
  if (!(u.protocol === 'http:' || (publicSide && u.protocol === 'https:')) || u.username || u.password || u.pathname !== '/' || u.search || u.hash) throw new Error('expected bare HTTP origin');
  return u;
}

function assigned(ip) {
  return Object.values(networkInterfaces()).flat().some(row => row?.address === ip ||
    (isIP(ip) === 6 && isIP(row?.address) === 6 && !row.address.includes('%') && new URL(`http://[${row.address}]`).hostname === `[${ip}]`));
}
export function nativeTarget(upstreamOrigin) {
  const up = origin(upstreamOrigin), ip = up.hostname.replace(/^\[|\]$/g,''), family = isIP(ip);
  if (!family || up.origin !== upstreamOrigin || ip === '0.0.0.0' || ip === '::' || ip.startsWith('::ffff:')) throw new Error('DSH upstream must be the canonical HTTP origin of a concrete Host bind IP');
  const nativeRemote = !(family === 4 ? ip.startsWith('127.') : ip === '::1');
  if (nativeRemote && !assigned(ip)) throw new Error('DSH upstream is not a local interface');
  return {up, ip, family, nativeRemote};
}
/** Call only after outer session admission. upstreamOrigin must be supplied by the Host, never a browser setting. */
export function createProxy({ routes=createRoutes(), upstreamOrigin, publicOrigin, getLaunchToken, allowNativeRemote=false }) {
  const {up, ip, family, nativeRemote} = nativeTarget(upstreamOrigin), ext = origin(publicOrigin,true);
  if (nativeRemote && allowNativeRemote !== true) throw new Error('Non-loopback native entrance requires explicit consent');
  // Do not release an upstream socket to HTTP (including its launch token) until
  // both endpoints are verified. A loopback source prevents network-routable
  // traffic; hosts that cannot make this strictly local connection fail closed.
  const agent = new http.Agent({keepAlive:false});
  agent.createConnection = (_options, done) => {
    if (nativeRemote && !assigned(ip)) { done(new Error('native interface no longer local')); return; }
    const localAddress = family===4 ? '127.0.0.1' : '::1';
    const sock = connect({host:ip, port:Number(up.port)||80, family, localAddress});
    const timeout=setTimeout(()=>sock.destroy(new Error('native connect timeout')),5000);timeout.unref();
    const error = e => {clearTimeout(timeout);done(e);};
    sock.once('error',error);
    sock.once('connect',()=>{
      clearTimeout(timeout);
      if(sock.localAddress!==localAddress || sock.remoteAddress!==ip || (nativeRemote&&!assigned(ip))) { sock.destroy(new Error('non-local native connection'));return; }
      sock.removeListener('error',error);done(null,sock);
    });
  };
  if (ext.origin === up.origin || typeof getLaunchToken !== 'function') throw new Error('invalid proxy configuration');
  const cookieName = 'dsh-auth-' + createHash('sha256').update(up.host).digest('base64url');
  const devices = new Map();
  let closed = false;
  function check(req, ws) {
    const h = req.headers;
    for (const field of ['host', 'origin', 'sec-fetch-site', 'cookie', 'connection', 'upgrade', 'sec-websocket-key', 'sec-websocket-version']) {
      if (req.headersDistinct[field]?.length > 1) fail(400);
    }
    if (h.host?.toLowerCase() !== ext.host || (h.origin !== undefined && h.origin !== ext.origin) || h['sec-fetch-site'] === 'cross-site') fail(403);
    if (!['GET','HEAD','POST'].includes(req.method)) fail(405);
    if (req.method !== 'POST' && (h['transfer-encoding'] !== undefined || (h['content-length'] !== undefined && h['content-length'] !== '0'))) fail(400);
    // We reconstruct framing and authority; never reinterpret hop-by-hop nominated fields as end-to-end.
    if ((h.connection ?? '').split(',').some(k => !['close','keep-alive', ...(ws ? ['upgrade'] : [])].includes(k.trim().toLowerCase()) && k.trim())) fail(400);
    if ((ws || req.method === 'POST') && h.origin !== ext.origin) fail(403);
    const path = target(req.url);
    const marker = routes.get(path)?.marker;
    if (req.method === 'POST' && marker) {
      // The native route rejects conflicting Fetch Metadata; don't erase that evidence on relay.
      if (h['sec-fetch-site'] !== undefined && h['sec-fetch-site'] !== 'same-origin') fail(403);
      if (req.headersDistinct[marker]?.length > 1) fail(400);
    }
    if (ws && (req.method !== 'GET' || path !== '/api/remote.mux' || h.upgrade?.toLowerCase() !== 'websocket' || !/(?:^|,)\s*upgrade\s*(?:,|$)/i.test(h.connection ?? '') || h['sec-websocket-version'] !== '13' || !/^[A-Za-z0-9+/]{22}==$/.test(h['sec-websocket-key'] ?? ''))) fail(400);
    return path;
  }
  function state(id) {
    if (closed || typeof id !== 'string' || !id) fail(401);
    if (!devices.has(id)) devices.set(id, { abort: new AbortController(), sockets: new Set(), auth: null });
    return devices.get(id);
  }
  function revoke(id) {
    const s = devices.get(id);
    if (!s) return;
    devices.delete(id); s.abort.abort();
    for (const socket of s.sockets) socket.destroy();
    s.sockets.clear(); s.auth = null;
  }
  async function mint(s) {
    const token = await getLaunchToken();
    if (typeof token !== 'string' || !token || s.abort.signal.aborted) fail(502);
    return new Promise((resolve, reject) => {
      const r = http.get(new URL('/?'+new URLSearchParams({ token }), up), { signal: s.abort.signal, agent }, res => {
        res.on('error', reject); res.resume();
        const cookies = res.headers['set-cookie'];
        const pair = cookies?.[0]?.split(';')[0];
        if (res.statusCode !== 303 || res.headers.location !== './' || cookies?.length !== 1 || !pair?.startsWith(cookieName+'=') || !/^v1\.[\w-]+\.[\w-]+$/.test(pair.slice(cookieName.length+1))) { reject(new Error('DSH credential exchange failed')); return; }
        resolve(pair);
      });
      r.setTimeout(5000, () => r.destroy(new Error('DSH credential exchange timeout'))); r.on('error', reject);
    });
  }
  function credential(s) {
    return s.auth ??= mint(s).catch(e => { s.auth = null; throw e; });
  }
  function upstreamOptions(req, s, cookie, path, ws, marker) {
    const headers = ws ? pick(req.headers, ['sec-websocket-key', 'sec-websocket-version', 'sec-websocket-extensions', 'sec-websocket-protocol']) : pick(req.headers, requestFields);
    if (!ws && req.method === 'POST' && marker && req.headers[marker] === '1') headers[marker] = '1';
    if (ws) Object.assign(headers, {connection:'Upgrade', upgrade:'websocket'});
    if (req.headers.origin) headers.origin = up.origin;
    return { method:req.method, path, headers:{ ...headers, host:up.host, cookie }, signal:s.abort.signal, agent };
  }
  async function forward(req, res, deviceId) {
    const reject = (code) => { if (res.destroyed || res.writableEnded) return; if (res.headersSent) return res.destroy(); res.writeHead(code, {'cache-control':'no-store'}); res.end(); };
    const row = req.method==='POST' ? routes.get(req.url) : undefined;
    let sent=false, counted=false;
    function failure(reason){
      if(!row||counted)return;
      counted=true;row.lastReason=reason;
      if(sent)row.failed++;else row.rejected++;
    }
    try {
      const path = check(req, false), s = state(deviceId);
      const marker = row?.marker;
      const valid = marker && req.headers[marker]==='1';
      const suspect = !row && req.method==='POST' && /^\/api\/[a-z0-9-]+\//.test(path) &&
        Object.keys(req.headers).some(k=>k.startsWith('x-'+path.split('/')[2]+'-') && req.headers[k]==='1');
      const cookie = await credential(s);
      if (res.destroyed || s.abort.signal.aborted) return reject(401);
      // Never promote a request that arrived before registration, or forward
      // a stale marker if its owner unloaded during the credential exchange.
      if(row && routes.get(path)!==row){failure('registration-changed');return reject(409);}
      if(row && !valid)failure(req.headers[marker]===undefined?'missing-marker':'invalid-marker');
      const r = http.request(up, upstreamOptions(req,s,cookie,path,false,valid?marker:undefined), upstream => {
        if(upstream.statusCode>=400)failure(upstream.statusCode===403?'upstream-403':'upstream-error');
        if(suspect && upstream.statusCode===403)routes.unknown();
        upstream.on('error', () => reject(502));
        const headers = { ...pick(upstream.headers, responseFields), 'cache-control':'private, no-store', 'referrer-policy':'same-origin' };
        // Only origin-relative redirects can leave this boundary. Never return native credentials.
        if (upstream.headers.location !== undefined) {
          try { headers.location = target(upstream.headers.location); } catch { upstream.destroy(); return reject(502); }
        }
        if (upstream.statusCode === 401) s.auth = null; // re-exchange on next request, never replay writes
        res.writeHead(upstream.statusCode, headers); upstream.pipe(res);
      });
      if(valid){row.forwarded++;sent=true;}
      r.on('error', () => {failure('upstream-error');reject(502);}); res.once('close', () => r.destroy()); req.once('error', () => r.destroy()); req.pipe(r);
    } catch (e) { if(e?.proxyCode===403 || e?.proxyCode===400)failure(e.proxyCode===403?'invalid-origin':'invalid-marker'); reject(e?.proxyCode ?? 502); }
  }
  async function upgrade(req, socket, head, deviceId) {
    let active = false;
    const reject = code => { if (socket.destroyed || socket.writableEnded) return; if (active) return socket.destroy(); socket.end(`HTTP/1.1 ${code} ${http.STATUS_CODES[code]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`); };
    socket.on('error', () => socket.destroy()); socket.pause();
    try {
      const path = check(req, true), s = state(deviceId);
      s.sockets.add(socket); socket.once('close', () => s.sockets.delete(socket));
      const cookie = await credential(s);
      if (socket.destroyed || s.abort.signal.aborted) return reject(401);
      const r = http.request(up, upstreamOptions(req,s,cookie,path,true));
      socket.once('close', () => r.destroy()); r.on('error', () => reject(502));
      r.once('response', res => { res.on('error', () => {}); res.resume(); if (res.statusCode === 401) s.auth = null; reject([401,403,409].includes(res.statusCode) ? res.statusCode : 502); });
      r.once('upgrade', (res, peer, extra) => {
        peer.on('error', () => socket.destroy()); peer.once('close', () => socket.destroy()); socket.once('close', () => peer.destroy());
        const expected = createHash('sha1').update(req.headers['sec-websocket-key']+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
        if (socket.destroyed || s.abort.signal.aborted || res.statusCode !== 101 || res.headers.upgrade?.toLowerCase() !== 'websocket' || res.headers['sec-websocket-accept'] !== expected) { peer.destroy(); return reject(502); }
        const headers = pick(res.headers, ['sec-websocket-accept','sec-websocket-extensions','sec-websocket-protocol']);
        active = true;
        socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'+Object.entries(headers).map(([k,v])=>`${k}: ${v}\r\n`).join('')+'\r\n');
        if (extra.length) socket.write(extra); if (head.length) peer.write(head);
        socket.pipe(peer); peer.pipe(socket);
      });
      r.end();
    } catch(e) { reject(e?.proxyCode ?? 502); }
  }
  return { http:forward, upgrade, revoke, close() { closed = true; for (const id of devices.keys()) revoke(id); } };
}
