import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import { runInNewContext } from 'node:vm';
import { createGateway } from './server.mjs';

async function fixture(t) {
  const origin = 'http://127.0.0.1:7892';
  let forwards = 0, lookups = 0;
  const gateway = createGateway({publicOrigin: origin,
    auth: {session() { lookups++; return null; }},
    proxy: {http(_req, res) { forwards++; res.end(); }, close() {}}});
  t.after(() => { gateway.close(); assert.equal(forwards, 0); assert.equal(lookups, 0); });
  gateway.server.listen(0, '127.0.0.1');
  await once(gateway.server, 'listening');
  return (path, method = 'GET', headers = {}) => new Promise((resolve, reject) => {
    const req = http.request({host: '127.0.0.1', port: gateway.server.address().port, path, method,
      headers: {host: '127.0.0.1:7892', ...headers}}, async res => {
      const chunks = []; for await (const chunk of res) chunks.push(chunk);
      resolve({status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks)});
    });
    req.on('error', reject); req.end();
  });
}

test('fixed manifest and PNG icons are available for anonymous GET/HEAD without consulting auth or upstream', async t => {
  const call = await fixture(t);
  const sizes = new Map([['/apple-touch-icon.png', 180], ['/icon-192.png', 192], ['/icon-512.png', 512], ['/icon-maskable-512.png', 512]]);
  for (const path of ['/manifest.webmanifest', ...sizes.keys()]) {
    const get = await call(path), head = await call(path, 'HEAD', {cookie:'dsh_vpn_sid=unused'});
    for (const r of [get, head]) {
      assert.equal(r.status, 200); assert.equal(r.headers['set-cookie'], undefined);
      assert.equal(r.headers['content-type'], sizes.has(path) ? 'image/png' : 'application/manifest+json');
      assert.equal(Number(r.headers['content-length']), get.body.length);
      assert.equal(r.headers['x-content-type-options'], 'nosniff');
    }
    assert.equal(head.body.length, 0);
    if (!sizes.has(path)) {
      const manifest = JSON.parse(get.body);
      assert.equal(manifest.scope, './'); assert.equal(manifest.start_url, './'); assert.equal(manifest.display, 'standalone');
      assert.deepEqual(manifest.icons.map(i => i.src).sort(), ['icon-192.png','icon-512.png','icon-maskable-512.png']);
    } else {
      assert.equal(get.body.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
      assert.equal(get.body.readUInt32BE(16), sizes.get(path)); assert.equal(get.body.readUInt32BE(20), sizes.get(path));
    }
  }
});

test('the gateway worker handles only plain root navigation and never caches a private response', async t => {
  const call = await fixture(t), path = '/dsh-install-sw.js', origin = 'https://dsh.example';
  const res = await call(path), head = await call(path, 'HEAD');
  assert.equal(res.status, 200); assert.match(res.headers['content-type'], /javascript/);
  assert.equal(res.headers['cache-control'], 'no-cache'); assert.equal(head.status, 200); assert.equal(head.body.length, 0);
  assert.equal(Number(head.headers['content-length']), res.body.length);
  let handler, count = 0;
  const denied = new Response('denied', {status:401});
  runInNewContext(res.body.toString(), {self: {location:{origin}, addEventListener(type, fn) { assert.equal(type, 'fetch'); handler = fn; }},
    Response, fetch: async () => { if (++count === 1) return denied; throw Error('offline'); }});
  function dispatch(url, method='GET', mode='navigate') {
    let result; handler({request:{url, method, mode}, respondWith(value) { result = value; }}); return result;
  }
  for (const [url, method, mode] of [[origin+'/api'], [origin+'/_vpn/login'], [origin+'/?session=x'],
    ['https://other.invalid/'], [origin+'/', 'POST'], [origin+'/', 'GET', 'same-origin']]) assert.equal(dispatch(url, method, mode), undefined);
  assert.equal(count, 0); assert.equal(await dispatch(origin+'/'), denied);
  const offline = await dispatch(origin+'/'); assert.equal(offline.status, 503); assert.equal(offline.headers.get('cache-control'), 'no-store');
  assert.match(await offline.text(), /离线/);
});

test('only exact public reads pass; normal gateway trust and login checks remain', async t => {
  const call = await fixture(t);
  for (const path of ['/api','/_vpn/devices','/sw.js','/icon-512.png/','/icon-512.png?x=1','/ICON-512.PNG','/dir/../icon-512.png','/%69con-512.png','//icon-512.png']) {
    assert.equal((await call(path)).status, 401, path);
  }
  assert.equal((await call('/')).status, 303);
  assert.equal((await call('/_vpn-admin')).status, 403);
  for (const method of ['POST', 'PUT', 'OPTIONS', 'DELETE']) {
    assert.equal((await call('/icon-512.png', method, {origin:'http://127.0.0.1:7892'})).status, 401);
  }
  for (const headers of [{host:'wrong.invalid'}, {origin:'http://wrong.invalid'}, {'sec-fetch-site':'cross-site'}]) {
    assert.equal((await call('/manifest.webmanifest','GET',headers)).status, 403);
  }
});
