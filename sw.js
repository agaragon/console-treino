// Rede primeiro, cache como reserva: online sempre abre a versão atual, offline abre a última salva.
const PREFIX = 'console-treino-', CACHE = PREFIX + 'v1';
const SHELL = ['./', 'model.js', 'app.js', 'pwa.js', 'manifest.webmanifest', 'icons/icon-192.png', 'icons/icon-512.png'];
const FONTS = ['https://fonts.googleapis.com', 'https://fonts.gstatic.com'];

self.addEventListener('install', ev => {
  ev.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL.map(u => new Request(u, { cache: 'reload' })))).then(() => self.skipWaiting()));
});

self.addEventListener('activate', ev => {
  // O cache é compartilhado por todo o domínio github.io do usuário: só apaga os deste app.
  ev.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith(PREFIX) && k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});

const put = async (req, res) => {
  if (res.ok || res.type === 'opaque') await (await caches.open(CACHE)).put(req, res.clone()).catch(() => {});
  return res;
};

self.addEventListener('fetch', ev => {
  const { request: req } = ev, url = new URL(req.url);
  if (req.method !== 'GET') return;
  const cached = () => caches.open(CACHE).then(c => c.match(req, { ignoreVary: true }));
  if (FONTS.includes(url.origin)) {
    ev.respondWith(cached().then(hit => hit || fetch(req).then(res => put(req, res))));
  } else if (url.origin === location.origin && url.href.startsWith(self.registration.scope)) {
    const get = req.mode === 'navigate' ? fetch(req) : fetch(req, { cache: 'no-cache' });
    ev.respondWith(get.then(res => put(req, res)).catch(async () =>
      await cached() || (req.mode === 'navigate' && await caches.match('./')) || Response.error()));
  }
});
