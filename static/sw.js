/* عامل الخدمة: إشعارات + فتح البطاقة بلا إنترنت (آخر نسخة محفوظة) */
const CACHE = "loyalty-v1";
self.addEventListener("install", e => { self.skipWaiting(); e.waitUntil(caches.open(CACHE).then(c => c.addAll(["/static/style.css", "/icon.svg"]))); });
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));

self.addEventListener("fetch", e => {
  const u = new URL(e.request.url);
  if (e.request.method !== "GET" || u.origin !== location.origin) return;
  if (u.pathname.startsWith("/c/") || u.pathname.startsWith("/static/") || u.pathname === "/icon.svg") {
    // الشبكة أولاً، وإذا ما في نت بنعرض آخر نسخة
    e.respondWith(fetch(e.request).then(r => { const cp = r.clone(); caches.open(CACHE).then(c => c.put(e.request, cp)); return r; })
      .catch(() => caches.match(e.request)));
  }
});

self.addEventListener("push", e => {
  let d = {}; try { d = e.data.json(); } catch (_) { d = { title: "تذكير", body: e.data ? e.data.text() : "" }; }
  e.waitUntil((async () => {
    await self.registration.showNotification(d.title || "", { body: d.body || "", icon: "/icon.svg", badge: "/icon.svg", dir: "rtl", lang: "ar", data: { url: d.url || "/" } });
    const cl = await self.clients.matchAll({ type: "window" });
    cl.forEach(c => c.postMessage({ type: "refresh" }));     // حدّث البطاقة إذا كانت مفتوحة
  })());
});

self.addEventListener("notificationclick", e => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || "/";
  e.waitUntil(self.clients.matchAll({ type: "window" }).then(cl => {
    for (const c of cl) if (new URL(c.url).pathname === url && "focus" in c) return c.focus();
    return self.clients.openWindow(url);
  }));
});
