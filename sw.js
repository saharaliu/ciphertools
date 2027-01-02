/* ciphertools - 极简 Service Worker：离线缓存（网络优先导航，静态资源 stale-while-revalidate） */
const CACHE_NAME = 'ciphertools-v11';

const PRECACHE_URLS = [
    './',
    'index.html',
    'pages/help.html',
    'pages/help-en.html',
    'pages/kb.html',
    'pages/kb/articles.js',
    'pages/kb/article.css',
    'pages/kb/sm2-vs-rsa.html',
    '404.html',
    'manifest.json',
    'css/style.css?v=8',
    'js/i18n.js?v=8',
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
    'js/app.js?v=10',
    'js/cert.js',
    'favicon.ico',
    'assets/icons/apple-touch-icon.png',
    'assets/icons/icon-192.png',
    'assets/icons/icon-512.png',
    'assets/images/og-image.png'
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

    // 页面导航与文章索引：网络优先，确保新文章立即出现
    if (req.mode === 'navigate' || new URL(req.url).pathname.endsWith('/pages/kb/articles.js')) {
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
