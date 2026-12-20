const CACHE = 'bookdetective-v8-security';
const ASSETS = ['./', './index.html', './styles.css', './features.css', './dialog.css', './dialog-controls.js?v=8', './app.js?v=8', './camera-fix.js', './isbn-lookup.js', './manifest.webmanifest', './icon.svg'];
const scope = new URL(self.registration.scope);
const appPaths = new Set([scope.pathname, new URL('index.html', scope).pathname]);
const assets = new Set(ASSETS.map(path => new URL(path, scope).href));
self.addEventListener('install', event => event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(ASSETS)).then(() => self.skipWaiting())));
self.addEventListener('activate', event => event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key.startsWith('bookdetective-') && key !== CACHE).map(key => caches.delete(key)))).then(() => self.clients.claim())));
self.addEventListener('fetch', event => {
  if (event.request.method !== 'GET') return;
  const url = new URL(event.request.url);
  if (url.origin !== scope.origin) return;
  if (event.request.mode === 'navigate' && appPaths.has(url.pathname)) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE);
      try {
        const response = await fetch(event.request);
        if (!response.ok) return await cache.match('./index.html') || response;
        if (!response.redirected && response.headers.get('Content-Type')?.includes('text/html')) {
          await cache.put('./index.html', response.clone()).catch(() => {});
        }
        return response;
      } catch {
        return await cache.match('./index.html') || Response.error();
      }
    })());
  } else if (assets.has(url.href)) {
    event.respondWith(caches.open(CACHE).then(cache => cache.match(event.request)).then(hit => hit || fetch(event.request)));
  }
});
