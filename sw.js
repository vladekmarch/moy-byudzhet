// Fresh version when there is internet, the last opened one when there is not.
// Everything cached here is exactly what the site serves, so data stays encrypted.
const CACHE = "budget-phone-v1";
const FILES = ["./", "lock.js", "budget.bin", "manifest.webmanifest", "icon-192.png"];
// Roaming can be slow; the old version is shown only when the new one does not arrive in time.
const TIMEOUT_MS = 15000;

self.addEventListener("install", (event) => {
  self.skipWaiting();
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(FILES.map((file) => new Request(file, { cache: "no-cache" })))));
});
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method === "GET" && url.origin === self.location.origin) event.respondWith(respond(event));
});

async function respond(event) {
  const cache = await caches.open(CACHE);
  const cached = await cache.match(event.request, { ignoreSearch: true });
  const network = fetch(event.request, { cache: "no-cache" });
  event.waitUntil(network.then((response) => (response.ok ? cache.put(event.request, response.clone()) : undefined)).catch(() => undefined));
  if (!cached) return network;
  const timeout = new Promise((resolve) => setTimeout(resolve, TIMEOUT_MS));
  const response = await Promise.race([network, timeout]).catch(() => undefined);
  return response?.ok ? response : cached;
}
