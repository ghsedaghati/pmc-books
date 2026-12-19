/* PMC books service worker: engine/fonts cache-first (file names change when they change); book data network-first with offline fallback */
const V='pmc-cd819a40d4';
self.addEventListener('install',e=>{self.skipWaiting();e.waitUntil(caches.open(V).then(c=>c.addAll(['./assets/reader.fd4844a411.css','./assets/reader.c258318911.js'])))});
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k.startsWith('pmc-')&&k!==V).map(k=>caches.delete(k)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.origin!==location.origin)return;
 const put=(req,res)=>{if(res&&res.ok){const c=res.clone();caches.open(V).then(x=>x.put(req,c))}return res};
 if(u.pathname.includes('/assets/')) e.respondWith(caches.match(e.request).then(r=>r||fetch(e.request).then(res=>put(e.request,res))));
 else e.respondWith(fetch(e.request).then(res=>put(e.request,res)).catch(()=>caches.match(e.request,{ignoreSearch:true})));});
