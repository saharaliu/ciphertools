/* ciphertools - 极简 Service Worker：离线缓存（网络优先导航，静态资源 stale-while-revalidate） */
const CACHE_NAME = 'ciphertools-v1';

const PRECACHE_URLS = [
    './',
    'index.html',
    'help.html',
    'help-en.html',
    '404.html',
    'manifest.json',
    'css/style.css?v=2',
    'js/i18n.js',
    'js/aes.js',
    'js/rsa.js',
    'js/md5.js',
    'js/sm2.js',
    'js/sm3.js',
    'js/sm4.js',
    'js/gmsm-all.js',
    'js/asn1.js',
    'js/pki.js',
    'js/yaml.js',
    'js/app.js',
    'js/cert.js',
    'favicon.ico',
    'apple-touch-icon.png',
    'icon-192.png',
    'icon-512.png',
    'og-image.png'
];

self.addEventListener('install', (event) => {
    event.waitUntil(
        caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE_URLS)).then(() => self.skipWaiting())
    );
});

self.addEventListener('activate', (event) => {
    event.waitUntil(
        caches.keys().then((keys) =>
            Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
        ).then(() => self.clients.claim())
    );
});

self.addEventListener('fetch', (event) => {
    const req = event.request;
    if (req.method !== 'GET' || new URL(req.url).origin !== self.location.origin) return;

    // 页面导航：网络优先，失败回退缓存，再回退 404 页
    if (req.mode === 'navigate') {
        event.respondWith(
            fetch(req)
                .then((res) => {
                    const copy = res.clone();
                    caches.open(CACHE_NAME).then((c) => c.put(req, copy));
                    return res;
                })
                .catch(() =>
                    caches.match(req).then((hit) => hit || caches.match('404.html'))
                )
        );
        return;
    }

    // 静态资源：缓存优先，后台静默更新
    event.respondWith(
        caches.match(req).then((hit) => {
            const refresh = fetch(req).then((res) => {
                if (res && res.ok) {
                    const copy = res.clone();
                    caches.open(CACHE_NAME).then((c) => c.put(req, copy));
                }
                return res;
            }).catch(() => hit);
            return hit || refresh;
        })
    );
});
