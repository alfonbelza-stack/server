'use strict';
// ממסר: מקבל פנייה (GET או POST), מעביר לכתובת שבפרמטר url ומחזיר את התשובה כמו שהיא
const http = require('http');
const crypto = require('crypto');

const KEY = process.env.RELAY_KEY || '';
// רשימת דומיינים מותרים, מופרדים בפסיק. בלי זה כל אחד יוכל להשתמש בשרת שלך
const ALLOWED = String(process.env.ALLOWED_HOSTS || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);

function sameKey(a) {
  const x = Buffer.from(String(a || '')), y = Buffer.from(KEY);
  return y.length > 0 && x.length === y.length && crypto.timingSafeEqual(x, y);
}
function readBody(req) {
  return new Promise((ok, bad) => {
    let d = '';
    req.on('data', c => { d += c; if (d.length > 1e6) { bad(new Error('too big')); req.destroy(); } });
    req.on('end', () => ok(d));
    req.on('error', bad);
  });
}
function send(res, status, body, type) {
  res.writeHead(status, { 'Content-Type': type || 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(body);
}

http.createServer(async (req, res) => {
  try {
    const me = new URL(req.url, 'http://x');
    if (me.pathname === '/health') return send(res, 200, 'ok');
    const params = me.searchParams;
    if (req.method === 'POST') {
      for (const [k, v] of new URLSearchParams(await readBody(req))) params.append(k, v);
    }
    if (!sameKey(params.get('relay_key'))) return send(res, 403, 'forbidden');

    const target = new URL(params.get('url') || '');
    if (target.protocol !== 'https:' || !ALLOWED.includes(target.hostname)) return send(res, 403, 'url not allowed');
    // כל שאר הפרמטרים עוברים, כולל שמות שחוזרים כמה פעמים
    for (const [k, v] of params) if (k !== 'url' && k !== 'relay_key') target.searchParams.append(k, v);

    const r = await fetch(target, { redirect: 'manual', signal: AbortSignal.timeout(120000) });
    const body = Buffer.from(await r.arrayBuffer());
    console.log(req.method, target.hostname + target.pathname, r.status, body.length);
    send(res, r.status, body, r.headers.get('content-type'));
  } catch (e) {
    console.error('relay', e.message);
    send(res, 502, 'relay error');
  }
}).listen(process.env.PORT || 3000);
