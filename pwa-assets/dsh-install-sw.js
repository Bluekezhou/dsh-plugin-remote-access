// Network-only: no precache, session storage, API interception or offline login.
self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET' || req.mode !== 'navigate' || req.url !== self.location.origin + '/') return;
  event.respondWith(fetch(req).catch(() => new Response('DSH 离线，请连接网络后刷新。', {
    status: 503,
    headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
  })));
});
