// Service worker: deixa o app instalável, abre SEM INTERNET (usa a última cópia salva) e abre o app ao tocar na notificação.
const CACHE = "central-v15";
const LIBS = "base-libs-v2";
const ARQ = ["./", "index.html", "manifest.json", "logo-192.png", "logo-512.png", "logo-96.png", "protemaxi.png", "icon.svg"];
const CDN = ["https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2"];
self.addEventListener("install", e => {
  self.skipWaiting();
  e.waitUntil(Promise.all([
    caches.open(CACHE).then(c => Promise.all(ARQ.map(u => c.add(new Request(u, { cache: "reload" })).catch(() => {})))),
    caches.open(LIBS).then(c => Promise.all(CDN.map(u => c.add(u).catch(() => {})))),
  ]));
});
self.addEventListener("activate", e => e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE && k !== LIBS).map(k => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener("fetch", e => {
  const req = e.request; if (req.method !== "GET") return;
  const u = new URL(req.url);
  // bibliotecas (Supabase, leitor de planilha…): usa a cópia salva e atualiza por trás
  if (u.hostname === "cdn.jsdelivr.net" || u.hostname === "cdnjs.cloudflare.com") {
    e.respondWith(caches.open(LIBS).then(async c => { const hit = await c.match(req); const net = fetch(req).then(r => { if (r.ok || r.type === "opaque") c.put(req, r.clone()); return r; }).catch(() => hit); return hit || net; }));
    return;
  }
  if (u.origin !== location.origin) return;
  // arquivos do app: tenta a internet; sem internet, usa a última cópia
  e.respondWith(fetch(req).then(r => { if (r.ok) { const c = r.clone(); caches.open(CACHE).then(x => x.put(req, c)); } return r; })
    .catch(async () => (await caches.match(req, { ignoreSearch: true })) || (req.mode === "navigate" ? (await caches.match("index.html")) || caches.match("./") : Response.error())));
});
self.addEventListener("notificationclick", e => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || "./#admin";
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then(ws => {
    for (const w of ws) if ("focus" in w) { w.navigate(url).catch(() => {}); return w.focus(); }
    return self.clients.openWindow(url);
  }));
});
