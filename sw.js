/* Study vault service worker, build e95e3bc11efc */
const VAULT = (() => {
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  function idb(mode, fn) {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open('study-vault', 1);
      req.onupgradeneeded = () => req.result.createObjectStore('kv');
      req.onerror = () => reject(req.error);
      req.onsuccess = () => {
        const db = req.result, tx = db.transaction('kv', mode), op = fn(tx.objectStore('kv'));
        tx.oncomplete = () => { db.close(); resolve(op.result); };
        tx.onerror = tx.onabort = () => { db.close(); reject(tx.error); };
      };
    });
  }
  return {
    b64,
    get: k => idb('readonly', s => s.get(k)),
    set: (k, v) => idb('readwrite', s => s.put(v, k)),
    del: k => idb('readwrite', s => s.delete(k)),
    importKey: raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']),
    // Blob layout: 12-byte IV, then AES-256-GCM ciphertext with its 16-byte tag. z = payload was gzipped.
    async open(key, buf, z) {
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(buf, 0, 12) }, key, new Uint8Array(buf, 12));
      if (!z) return plain;
      return new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
    },
  };
})();

const SHELL = 'vault-shell-v1', BLOBS = 'vault-blobs-v1';
const BASE = new URL('./', self.location.href).href;
const BASE_PATH = new URL(BASE).pathname;
const SHELL_FILES = ['index.html', '404.html', 'meta.json', 'e/manifest.bin'];

self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const cache = await caches.open(SHELL);
    await Promise.all(SHELL_FILES.map(async f => {
      try { const r = await fetch(BASE + f, { cache: 'no-store' }); if (r.ok) await cache.put(BASE + f, r); } catch {}
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) if (name !== SHELL && name !== BLOBS) await caches.delete(name);
    await self.clients.claim();
  })());
});

let state = null, lastRefresh = 0;
self.addEventListener('message', event => {
  if (event.data && event.data.type === 'reset') state = null;
  if (event.ports && event.ports[0]) event.ports[0].postMessage('ok');
});

class HttpError extends Error {
  constructor(status) { super('HTTP ' + status); this.status = status; }
}

// Timeout covers connecting and headers only, so big files on slow networks can still finish.
async function fromNetwork(url, ms) {
  const ctl = new AbortController(), timer = setTimeout(() => ctl.abort(), ms);
  try {
    const r = await fetch(url, { cache: 'no-store', signal: ctl.signal });
    if (!r.ok || r.redirected) throw new HttpError(r.status);
    return r;
  } finally { clearTimeout(timer); }
}

// Small shell files: network first so updates arrive, cached copy when offline.
async function shell(file, ms = 3000) {
  const cache = await caches.open(SHELL), url = BASE + file;
  try {
    const r = await fromNetwork(url, ms);
    await cache.put(url, r.clone());
    return r;
  } catch (err) {
    const hit = await cache.match(url);
    if (hit) return hit;
    throw err;
  }
}

async function loadState(fresh) {
  const raw = await VAULT.get('k');
  if (!raw) return null;
  const key = await VAULT.importKey(raw);
  const cached = fresh ? null : await (await caches.open(SHELL)).match(BASE + 'e/manifest.bin');
  const res = cached || await shell('e/manifest.bin', 8000);
  let man;
  try {
    man = JSON.parse(new TextDecoder().decode(await VAULT.open(key, await res.arrayBuffer(), 1)));
  } catch (err) {
    if (err.name === 'OperationError') { await VAULT.del('k'); return null; } // key from an older password
    throw err;
  }
  return { key, man, lower: new Map(Object.keys(man.files).map(k => [k.toLowerCase(), k])) };
}

function getState(fresh = false) {
  if (!state || fresh) {
    const p = loadState(fresh);
    state = p;
    p.then(s => { if (!s && state === p) state = null; }, () => { if (state === p) state = null; });
  }
  return state;
}

const lookup = (st, rel) => st.man.files[rel] || st.man.files[st.lower.get(rel.toLowerCase())] || null;

// Pages get the coach copy script (kept in the encrypted manifest) right after their charset tag, before any page script.
const CHARSET = /<meta\s+charset=["']?utf-8["']?\s*\/?>/i;
function withCoach(st, entry, body) {
  if (!st.man.coach || !entry.t.startsWith('text/html')) return body;
  const html = new TextDecoder().decode(body);
  const m = CHARSET.exec(html);
  if (!m) return body;
  const at = m.index + m[0].length;
  return html.slice(0, at) + '<script>' + st.man.coach + '</script>' + html.slice(at);
}

async function readBlob(st, entry) {
  const cache = await caches.open(BLOBS), url = BASE + entry.b;
  const hit = await cache.match(url);
  if (hit) {
    try { return await VAULT.open(st.key, await hit.arrayBuffer(), entry.z); }
    catch { await cache.delete(url); }
  }
  const buf = await (await fromNetwork(url, 20000)).arrayBuffer();
  const plain = await VAULT.open(st.key, buf, entry.z);
  await cache.put(url, new Response(buf, { headers: { 'Content-Type': 'application/octet-stream' } }));
  return plain;
}

const note = (title, body, status) => new Response(
  `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
  `<meta name="color-scheme" content="light dark"><title>${title}</title>` +
  `<style>body{font:17px/1.5 -apple-system,system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1.2rem}a{color:#0a64d8}</style>` +
  `<h1>${title}</h1>${body}<p><a href="#" onclick="history.back();return false">← Back</a> · <a href="${BASE}">Study vault home</a></p></html>`,
  { status, headers: { 'Content-Type': 'text/html; charset=utf-8' } });

async function serve(req, rel, search) {
  const nav = req.mode === 'navigate';
  let st = await getState().catch(() => null);
  if (!st) {
    if (nav) return Response.redirect(BASE + 'index.html?next=' + encodeURIComponent(rel + search), 302);
    return new Response('Locked', { status: 401 });
  }
  let entry = lookup(st, rel);
  if (!entry && Date.now() - lastRefresh > 60000) { // maybe added in a newer build
    lastRefresh = Date.now();
    st = (await getState(true).catch(() => null)) || st;
    entry = lookup(st, rel);
  }
  if (!entry) {
    return nav ? note('Not in the travel copy', '<p>This page is not in the travel copy. DI and Quant were left out.</p>', 404)
      : new Response('Not found', { status: 404 });
  }
  try {
    return new Response(withCoach(st, entry, await readBlob(st, entry)), { headers: { 'Content-Type': entry.t, 'Cache-Control': 'no-store' } });
  } catch (err) {
    if (err instanceof HttpError && err.status === 404) { // cached list is older than the site
      try {
        st = await getState(true);
        entry = st && lookup(st, rel);
        if (entry) return new Response(withCoach(st, entry, await readBlob(st, entry)), { headers: { 'Content-Type': entry.t, 'Cache-Control': 'no-store' } });
      } catch {}
    }
    return nav ? note('Not saved offline yet', '<p>Open this page once while online, or tap “Save images offline” on the vault home page.</p>', 503)
      : new Response('', { status: 503 });
  }
}

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith(BASE_PATH)) return;
  let rel;
  try { rel = decodeURIComponent(url.pathname.slice(BASE_PATH.length)).normalize('NFC'); } catch { return; }
  if (rel === 'sw.js') return;
  if (rel === '' || rel === 'index.html') {
    event.respondWith(shell('index.html', 2500).catch(() => note('Offline', '<p>The vault has not been saved on this device yet.</p>', 503)));
  } else if (SHELL_FILES.includes(rel)) {
    event.respondWith(shell(rel).catch(() => new Response('', { status: 504 })));
  } else if (rel.startsWith('e/')) {
    event.respondWith(caches.open(BLOBS).then(c => c.match(BASE + rel)).then(hit => hit || fetch(req)));
  } else {
    event.respondWith(serve(req, rel, url.search));
  }
});
