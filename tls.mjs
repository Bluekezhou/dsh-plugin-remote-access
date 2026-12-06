import http from 'node:http';
import https from 'node:https';
import { isIP } from 'node:net';
import { X509Certificate, createPrivateKey } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';

function fail(code) { throw Object.assign(new Error(code), { code }); }
function present(path) {
  try { lstatSync(path); return true; } catch (e) { if (e.code === 'ENOENT') return false; throw e; }
}
function readPem(path, secret) {
  if (typeof path !== 'string' || !isAbsolute(path)) fail('invalid_gateway_tls_path');
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || !st.size || st.size > 256 * 1024) fail('invalid_gateway_tls_file');
    if (secret && ((st.mode & 0o077) || (process.getuid && st.uid !== process.getuid()))) fail('insecure_gateway_tls_key');
    return readFileSync(fd);
  } finally { closeSync(fd); }
}

// Pass the validated local bind address from listenerConfig, not browser input.
// The returned TLS material stays in memory, never in gateway.json/status/logs.
export function gatewayTransport(host, port, env = process.env, stateDir = undefined) {
  const family = isIP(host);
  if (!family || host.includes('%') || !/^\d+$/.test(String(port)) || +port < 1 || +port > 65535) fail('invalid_gateway_tls_address');
  const authority = `${family === 6 ? `[${host}]` : host}:${port}`;
  // DSH_REMOTE_ACCESS_TLS_* wins; DSH_VPN_TLS_* stays honoured. '' must stay "set but incomplete", hence ??.
  let certPath = env.DSH_REMOTE_ACCESS_TLS_CERT ?? env.DSH_VPN_TLS_CERT, keyPath = env.DSH_REMOTE_ACCESS_TLS_KEY ?? env.DSH_VPN_TLS_KEY;
  if (certPath === undefined && keyPath === undefined && stateDir !== undefined) {
    const dir = join(stateDir, 'https');
    if (present(dir)) {
      const st = lstatSync(dir);
      if (!st.isDirectory() || (st.mode & 0o077) || (process.getuid && st.uid !== process.getuid())) fail('insecure_gateway_tls_dir');
      const c = join(dir, 'cert.pem'), k = join(dir, 'key.pem');
      if (present(c) || present(k)) { certPath = c; keyPath = k; }
    }
  }
  if (certPath === undefined && keyPath === undefined) return {publicOrigin: new URL(`http://${authority}`).origin, tlsOptions: null};
  if (!certPath || !keyPath) fail('incomplete_gateway_tls_config');
  const cert = readPem(certPath, false), key = readPem(keyPath, true);
  const leaf = new X509Certificate(cert), now = Date.now();
  if (!leaf.checkIP(host)) fail('gateway_tls_ip_mismatch');
  if (now < Date.parse(leaf.validFrom) || now >= Date.parse(leaf.validTo)) fail('gateway_tls_cert_not_current');
  if (!leaf.checkPrivateKey(createPrivateKey(key))) fail('gateway_tls_key_mismatch');
  return {publicOrigin: new URL(`https://${authority}`).origin, tlsOptions: {cert, key, minVersion: 'TLSv1.2'}};
}
export function createTransportServer(tlsOptions, options, handler) {
  return tlsOptions == null ? http.createServer(options, handler) : https.createServer({...options, ...tlsOptions}, handler);
}
