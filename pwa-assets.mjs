import { readFileSync } from 'node:fs';

// Native manifest/icons from @deepseek-ai/dsh-web-frontend 0.2.2-rc.5; the
// network-only worker is gateway-owned. Only literal package
// filenames reach the filesystem. Never normalize, decode, or forward req.url.
const assets = new Map([
  ['manifest.webmanifest', 'application/manifest+json'],
  ['dsh-install-sw.js', 'text/javascript; charset=utf-8'],
  ['apple-touch-icon.png', 'image/png'],
  ['icon-192.png', 'image/png'],
  ['icon-512.png', 'image/png'],
  ['icon-maskable-512.png', 'image/png'],
].map(([name, type]) => [`/${name}`, { type, bytes: readFileSync(new URL(`./pwa-assets/${name}`, import.meta.url)) }]));

export function servePwaAsset(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return false;
  const asset = assets.get(req.url);
  if (!asset) return false;
  res.writeHead(200, {
    'Content-Type': asset.type,
    'Content-Length': asset.bytes.length,
    'Cache-Control': req.url === '/dsh-install-sw.js' ? 'no-cache' : 'public, max-age=3600',
    'X-Content-Type-Options': 'nosniff',
    'Cross-Origin-Resource-Policy': 'same-origin',
  });
  res.end(req.method === 'HEAD' ? undefined : asset.bytes);
  return true;
}
