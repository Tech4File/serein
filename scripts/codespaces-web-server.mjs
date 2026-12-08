import http from 'node:http';
import { createReadStream, promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../frontend/web');
const host = process.env.SEREIN_WEB_LISTEN_HOST || '0.0.0.0';
const port = Number(process.env.SEREIN_WEB_PORT || 5173);
const apiBase = process.env.SEREIN_DEV_API_BASE || 'http://127.0.0.1:5000';
const version = (await fs.readFile(path.resolve(root, '../../VERSION'), 'utf8')).trim();

if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('SEREIN_WEB_PORT must be 1..65535');
const parsedApi = new URL(apiBase);
if (!['http:', 'https:'].includes(parsedApi.protocol) || parsedApi.username || parsedApi.password || parsedApi.pathname !== '/' || parsedApi.search || parsedApi.hash) {
  throw new Error('SEREIN_DEV_API_BASE must be an HTTP(S) origin without credentials, query, or fragment');
}
const apiOrigin = parsedApi.origin;
const mime = new Map([
  ['.css', 'text/css; charset=utf-8'], ['.html', 'text/html; charset=utf-8'],
  ['.js', 'text/javascript; charset=utf-8'], ['.mjs', 'text/javascript; charset=utf-8'],
  ['.json', 'application/json; charset=utf-8'], ['.svg', 'image/svg+xml'],
  ['.png', 'image/png'], ['.jpg', 'image/jpeg'], ['.jpeg', 'image/jpeg'],
  ['.webmanifest', 'application/manifest+json'], ['.wasm', 'application/wasm'],
  ['.ico', 'image/x-icon'], ['.webp', 'image/webp'], ['.gif', 'image/gif'],
]);

const server = http.createServer(async (req, res) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(self), microphone=(self), geolocation=()');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; font-src 'self' data:; connect-src 'self' https: wss: http://localhost:* http://127.0.0.1:* ws://localhost:* ws://127.0.0.1:*; media-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'");
  res.setHeader('Cache-Control', 'no-store');
  if (!['GET', 'HEAD'].includes(req.method || '')) {
    res.writeHead(405, { Allow: 'GET, HEAD' }).end();
    return;
  }
  let pathname;
  try { pathname = decodeURIComponent(new URL(req.url || '/', 'http://localhost').pathname); }
  catch { res.writeHead(400).end('Bad request'); return; }
  if (pathname === '/config.js' || pathname === '/config.js?v=' + encodeURIComponent(version)) {
    const body = `/* Codespaces-only runtime config; generated in memory, not committed. */\nwindow.SEREIN_CONFIG = Object.freeze({ apiBase: ${JSON.stringify(apiOrigin)}, version: ${JSON.stringify(version)} });\n`;
    res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Content-Length': Buffer.byteLength(body) });
    res.end(req.method === 'HEAD' ? undefined : body);
    return;
  }
  const relative = pathname === '/' ? 'index.html' : pathname === '/status' ? 'status.html' : pathname.replace(/^\/+/, '');
  const file = path.resolve(root, relative);
  if (file !== root && !file.startsWith(root + path.sep)) { res.writeHead(403).end('Forbidden'); return; }
  let stat;
  try {
    const real = await fs.realpath(file);
    if (real !== root && !real.startsWith(root + path.sep)) { res.writeHead(403).end('Forbidden'); return; }
    stat = await fs.stat(real);
    if (!stat.isFile()) { res.writeHead(404).end('Not found'); return; }
    res.writeHead(200, { 'Content-Type': mime.get(path.extname(real).toLowerCase()) || 'application/octet-stream', 'Content-Length': stat.size });
    if (req.method === 'HEAD') res.end();
    else createReadStream(real).pipe(res);
  } catch (error) {
    if (error && typeof error === 'object' && 'code' in error && error.code === 'ENOENT') res.writeHead(404).end('Not found');
    else { console.error('Static file read failed:', error); if (!res.headersSent) res.writeHead(500); res.end('Internal server error'); }
  }
});

server.listen(port, host, () => console.log(`Serein Web development server listening on ${host}:${port}; API ${apiOrigin}`));
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => server.close(() => process.exit(0)));
