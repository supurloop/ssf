// ssfhttpd interop page: runs each check, then POSTs the results to /result as JSON.
// The page is opened as http://127.0.0.1:PORT/?x=PORT2; PORT2 is the server's second
// listener, a different origin, so fetches to it are cross-origin (CORS).
'use strict';

const results = {};
const port2 = new URLSearchParams(location.search).get('x');
const other = 'http://127.0.0.1:' + port2;

// Twelve requests at once, each answered after 400 ms: a browser opens up to six
// connections to one origin, so they finish in about two rounds, not twelve.
async function parallel() {
  const t0 = performance.now();
  const n = [...Array(12).keys()];
  const bodies = await Promise.all(n.map(i => fetch('/slow/400?i=' + i).then(r => r.text())));
  results.parallel = bodies.every(b => b === 'slow\n') ? 'ok' : 'bad';
  results.parallelMs = Math.round(performance.now() - t0);
}

// The static files: the stylesheet applied, and app.js came gzip-coded.
function statics() {
  results.css = getComputedStyle(document.body).color === 'rgb(1, 2, 3)' ? 'ok' : 'bad';
  const js = performance.getEntriesByType('resource').find(e => e.name.endsWith('/app.js'));
  results.jsGzip = (js && js.encodedBodySize > 0 && js.encodedBodySize < js.decodedBodySize)
    ? 'ok' : 'bad:' + (js ? js.encodedBodySize + '/' + js.decodedBodySize : 'none');
}

// Revalidation: the second fetch sends If-None-Match and gets 304, which fetch shows as 200
// with the cached body.
async function revalidate() {
  const a = await fetch('/style.css', { cache: 'no-cache' }).then(r => r.text());
  const b = await fetch('/style.css', { cache: 'no-cache' }).then(r => r.text());
  results.revalidate = (a === b && a.length > 0) ? 'ok' : 'bad';
}

// CORS: a PUT with a JSON body needs a preflight; the server allows Content-Type only, so a
// request with another field is refused by the browser after its preflight.
async function cors() {
  try {
    const r = await fetch(other + '/api/value', {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: '{"v":42}' });
    results.corsPut = r.status + ':' + await r.text();
  } catch (e) {
    results.corsPut = 'error:' + e;
  }
  try {
    await fetch(other + '/api/value', {
      method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-Other': '1' },
      body: '{}' });
    results.corsRefused = 'allowed';
  } catch (e) {
    results.corsRefused = 'blocked';
  }
  try {
    const r = await fetch(other + '/hello');
    results.corsGet = (await r.text()) === 'hello\n' ? 'ok' : 'bad';
  } catch (e) {
    results.corsGet = 'error:' + e;
  }
}

// Server-Sent Events: the server sends three events and ends the stream; EventSource
// reconnects with Last-Event-ID and gets the next three.
function events() {
  return new Promise(resolve => {
    const seen = [];
    const es = new EventSource('/events');
    const stop = (why) => { es.close(); resolve(seen.join(',') + why); };
    const timer = setTimeout(() => stop(',timeout'), 20000);
    es.addEventListener('tick', e => {
      seen.push(e.lastEventId + '=' + e.data);
      if (seen.length === 6) { clearTimeout(timer); stop(''); }
    });
  });
}

async function main() {
  statics();
  await parallel();
  await revalidate();
  await cors();
  results.events = await events();
  document.getElementById('out').textContent = JSON.stringify(results, null, 1);
  await fetch('/result', { method: 'POST', body: JSON.stringify(results) });
}

main().catch(e => fetch('/result', { method: 'POST', body: JSON.stringify({ error: '' + e }) }));
