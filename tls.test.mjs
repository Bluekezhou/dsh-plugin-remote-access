import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { once } from 'node:events';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gatewayTransport, createTransportServer } from './tls.mjs';

function temp(t) {
  const root = mkdtempSync(join(tmpdir(), 'dsh-gateway-tls-'));
  t.after(() => rmSync(root,{recursive:true,force:true}));
  const dir = join(root,'https'); mkdirSync(dir,{mode:0o700});
  return {root, dir, cert:join(dir,'cert.pem'), key:join(dir,'key.pem')};
}
test('unset TLS preserves canonical HTTP including IPv6; half-config never does', t => {
  const {root,cert} = temp(t);
  assert.deepEqual(gatewayTransport('fd00::1',80,{},root), {publicOrigin:'http://[fd00::1]',tlsOptions:null});
  assert.throws(() => gatewayTransport('not.an.ip',7892,{}), {code:'invalid_gateway_tls_address'});
  assert.throws(() => gatewayTransport('127.0.0.1',7892,{DSH_REMOTE_ACCESS_TLS_CERT:''},root), {code:'incomplete_gateway_tls_config'});
  assert.throws(() => gatewayTransport('127.0.0.1',7892,{DSH_VPN_TLS_CERT:''},root), {code:'incomplete_gateway_tls_config'}); // legacy alias keeps '' = set but incomplete
  writeFileSync(cert,'not a cert');
  assert.throws(() => gatewayTransport('127.0.0.1',7892,{},root), {code:'ENOENT'});
});
test('does not follow key links, accept permissive key modes, or accept malformed PEM', t => {
  const {root,dir,cert,key}=temp(t), run=()=>gatewayTransport('127.0.0.1',7892,{},root);
  writeFileSync(cert,'invalid'); symlinkSync(cert,key); assert.throws(run);
  rmSync(key); writeFileSync(key,'invalid',{mode:0o600}); chmodSync(key,0o644);
  assert.throws(run,{code:'insecure_gateway_tls_key'}); chmodSync(key,0o600); assert.throws(run);
  chmodSync(dir,0o755); assert.throws(run,{code:'insecure_gateway_tls_dir'});
});
// The Go standard library ships a public localhost-only test pair. Never mint
// certificates, read user keys, or change a trust store in these tests.
let fixture;
try {
  const go = execFileSync('go',['env','GOROOT'],{encoding:'utf8',timeout:3000,stdio:['ignore','pipe','ignore']}).trim();
  const src = readFileSync(join(go,'src/net/http/internal/testcert/testcert.go'),'utf8');
  const blocks = [...src.matchAll(/`(-----BEGIN [^`]+?-----END [^`]+?-----)`/g)].map(m=>m[1]);
  if(blocks.length===2) fixture = {cert:blocks[0],key:blocks[1].replaceAll('TESTING KEY','PRIVATE KEY')};
} catch { /* optional fixture availability; never fall back to an actual key */ }
test('public IP-SAN test fixture validates; HTTPS round-trip verifies trust without issuing a cert', {skip: !fixture && 'requires Go SDK localhost fixture'}, async t => {
  const {root,cert,key}=temp(t); writeFileSync(cert,fixture.cert); writeFileSync(key,fixture.key,{mode:0o600});
  const {publicOrigin,tlsOptions} = gatewayTransport('127.0.0.1',7892,{},root);
  assert.equal(publicOrigin,'https://127.0.0.1:7892'); assert.equal(tlsOptions.minVersion,'TLSv1.2');
  assert.equal(gatewayTransport('::1',443,{DSH_REMOTE_ACCESS_TLS_CERT:cert,DSH_REMOTE_ACCESS_TLS_KEY:key}).publicOrigin,'https://[::1]');
  assert.equal(gatewayTransport('::1',443,{DSH_VPN_TLS_CERT:cert,DSH_VPN_TLS_KEY:key}).publicOrigin,'https://[::1]'); // legacy alias
  assert.throws(()=>gatewayTransport('192.168.1.1',7892,{},root),{code:'gateway_tls_ip_mismatch'});
  const server=createTransportServer(tlsOptions,{requestTimeout:5000},(req,res)=>res.end(req.socket.encrypted?'encrypted':'plain'));
  server.listen(0,'127.0.0.1'); await once(server,'listening'); t.after(()=>new Promise(resolve=>server.close(resolve)));
  const ask=(ca)=>new Promise((resolve,reject)=>https.get({host:'127.0.0.1',port:server.address().port,ca,agent:false,timeout:3000},res=>{let data='';res.on('data',b=>data+=b);res.on('end',()=>resolve(data));}).on('error',reject));
  assert.equal(await ask(fixture.cert),'encrypted'); await assert.rejects(ask([]));
});
