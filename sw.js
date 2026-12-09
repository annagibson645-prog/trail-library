// Unlocks pages as they are asked for. Everything under app/ exists only as encrypted files in vault/.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", e => e.waitUntil(self.clients.claim()));

const TYPES = { html: "text/html; charset=utf-8", css: "text/css; charset=utf-8", js: "text/javascript; charset=utf-8", woff2: "font/woff2", mp3: "audio/mpeg" };

function saved() {
  return new Promise((res, rej) => {
    const open = indexedDB.open("trail-library", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("k");
    open.onerror = () => rej(open.error);
    open.onsuccess = () => {
      const req = open.result.transaction("k").objectStore("k").get("key");
      req.onsuccess = () => res(req.result);
      req.onerror = () => rej(req.error);
    };
  });
}

async function unlock(request, rel) {
  const home = () => request.mode === "navigate" ? Response.redirect(self.registration.scope, 302) : new Response("Locked", { status: 403 });
  const entry = await saved();
  if (!entry) return home();
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(entry.salt + "|" + rel));
  const name = [...new Uint8Array(hash)].map(x => x.toString(16).padStart(2, "0")).join("").slice(0, 32) + ".bin";
  const res = await fetch(self.registration.scope + "vault/" + name, { cache: "no-cache" });
  if (!res.ok) return request.mode === "navigate" ? home() : new Response("Not found", { status: 404 });
  const buf = await res.arrayBuffer();
  let packed;
  try {
    packed = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, entry.key, buf.slice(12));
  } catch (e) { return home(); }
  const body = new Blob([packed]).stream().pipeThrough(new DecompressionStream("gzip"));
  return new Response(body, { headers: { "Content-Type": TYPES[rel.split(".").pop()] || "application/octet-stream" } });
}

self.addEventListener("fetch", e => {
  const url = new URL(e.request.url), app = new URL("app/", self.registration.scope);
  if (e.request.method !== "GET" || url.origin !== app.origin || !url.pathname.startsWith(app.pathname)) return;
  let rel = decodeURIComponent(url.pathname.slice(app.pathname.length));
  if (!rel || rel.endsWith("/")) rel += "index.html";
  e.respondWith(unlock(e.request, rel));
});
