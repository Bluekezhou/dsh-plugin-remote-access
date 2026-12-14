import {nativeBrowser} from './native-browser.mjs';
import {launchToken} from './gateway.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {join} from 'node:path';
import {createHash} from 'node:crypto';

// Real provider and Connection, but no HTTP server, disk store or profile.
test('Token browser and interactive API owners have distinct admission provenance', {skip: !process.env.DSH_INSTALL_DIR}, async t => {
  const load = createRequire(join(process.env.DSH_INSTALL_DIR, 'package.json'));
  const {Context} = load('@deepseek-ai/cordis');
  const token = load('@deepseek-ai/dsh-host-authentication-token');
  const ctx = new Context(), records = new Map(), routes = new Map();
  t.after(() => ctx.fiber.dispose());
  const host = '127.0.0.1:12345', origin = 'http://' + host;
  ctx.provide('webServer', {protocol: 'http:', port: 12345, host: '127.0.0.1', register(route) {
    routes.set(route.path, route); return () => routes.delete(route.path);
  }});
  ctx.provide('credentials', {
    async modifyRecord(k, fn) { const v = await fn(records.get(k)); if (v) records.set(k, v); return records.get(k); },
    async readRecord(k) { return records.get(k); },
  });
  await ctx.plugin(load('@deepseek-ai/dsh-client-connection'), {});
  const hub = ctx.plugin(load('@deepseek-ai/dsh-device-hub').default, {});
  await hub;
  await ctx.plugin(token, {});
  await new Promise(resolve => setImmediate(resolve));
  const value = launchToken(ctx, origin);
  assert.ok(value);
  const search = '?token=' + value;
  async function sample(url) {
    let cookie;
    const req = {method: 'GET', headers: {host}, url};
    const res = {writeHead(s, h) {
      cookie = h['set-cookie']?.split(';')[0];
      if (url.startsWith('/?')) {
        // Confirm the exchange still meets the proxy's exact cookie contract.
        const prefix = 'dsh-auth-' + createHash('sha256').update(host).digest('base64url') + '=';
        assert.equal(s, 303);
        assert.ok(h.location === './' && cookie?.startsWith(prefix));
        assert.ok(/^v1\.[\w-]+\.[\w-]+$/.test(cookie.slice(prefix.length)));
      }
    }, end() {}};
    if (url.startsWith('/connect')) await routes.get('/connect').handler(req, res);
    else await ctx.waterfall(ctx.webServer, 'webserver/request', req, res, () => {});
    return ctx.connection.admit({...req, url: '/', headers: {host, cookie}}).peer;
  }
  const browser = await sample('/' + search);
  const api = await sample('/connect' + search + '&interactions=answer');
  for (const peer of [browser, api, ctx.connection.browserPeer]) {
    assert.equal(peer?.principal.kind, 'owner');
    assert.equal(peer.interactions, 'answer');
    assert.equal(nativeBrowser(ctx, peer), peer === browser);
  }
  const paired = ctx.connection.createPeer({principal: {kind: 'owner'}});
  ctx.deviceHub.bindLogin(paired, {id: crypto.randomUUID(), kind: 'browser', secure: false});
  assert.ok(ctx.deviceHub.lookup(paired));
  assert.equal(nativeBrowser(ctx, paired), false);
  await hub.dispose();
  assert.equal(nativeBrowser(ctx, browser), false);
});

test('only a single canonical native login entry is usable', () => {
  const origin = 'http://127.0.0.1:12345';
  const url = origin + '/?token=' + 'x'.repeat(43);
  for (const urls of [[], [url, url], [url + '&token=x'], [url + '#x'], [url.replace('12345', '8080')], [origin + '/?token=']]) {
    const ctx = {webServer: {}, emit(server, event, base, entries) {
      assert.equal(server, ctx.webServer);
      assert.equal(event, 'webserver/entry-url');
      assert.equal(base, origin + '/');
      for (const url of urls) entries.push({label: 'dsh web', url});
    }};
    assert.ok(!launchToken(ctx, origin));
  }
});
