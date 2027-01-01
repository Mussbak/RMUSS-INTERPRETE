// Avis, statistiques, annonce et administration de RMUSS Interprète.
// Les secrets (mot de passe, base de données) restent dans Vercel, jamais dans ce fichier.
const crypto = require('crypto');
const env = end => { const k = Object.keys(process.env).find(k => k.endsWith(end)); return k ? process.env[k] : ''; };
const DB = () => ({ url: env('KV_REST_API_URL') || env('UPSTASH_REDIS_REST_URL'), tok: env('KV_REST_API_TOKEN') || env('UPSTASH_REDIS_REST_TOKEN') });
const PASS = () => process.env.ADMIN_PASSWORD || '';

async function db(...cmds) {
  const { url, tok } = DB();
  const r = await fetch(url.replace(/\/$/, '') + '/pipeline', { method: 'POST', headers: { Authorization: 'Bearer ' + tok }, body: JSON.stringify(cmds) });
  if (!r.ok) throw new Error('base');
  return (await r.json()).map(x => { if (x.error) throw new Error('base'); return x.result; });
}
const hmac = s => crypto.createHmac('sha256', 'rmuss-admin:' + PASS()).update(s).digest('hex');
const same = (a, b) => { const h = x => crypto.createHash('sha256').update(String(x)).digest(); return crypto.timingSafeEqual(h(a), h(b)); };
const day = (n = 0) => new Date(Date.now() - n * 864e5).toISOString().slice(0, 10);
const txt = (v, n) => String(v == null ? '' : v).trim().slice(0, n);
const obj = a => { if (!Array.isArray(a)) return a || {}; const o = {}; for (let i = 0; i < a.length; i += 2) o[a[i]] = a[i + 1]; return o; };
const list = a => Object.entries(obj(a)).map(([id, v]) => { try { return { id, ...JSON.parse(v) }; } catch (e) { return null; } }).filter(Boolean);
// l'adresse du visiteur n'est jamais gardée en clair, et s'efface toute seule
const who = req => hmac(txt(req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || '?', 80)).slice(0, 20);
async function limit(key, max, sec) { const [n] = await db(['INCR', key]); if (n === 1) await db(['EXPIRE', key, sec]); return n <= max; }
const logged = req => {
  const c = /(?:^|;\s*)rmuss_admin=(\d+)\.([0-9a-f]{64})/.exec(req.headers.cookie || '');
  return !!c && Number(c[1]) > Date.now() && same(hmac(c[1]), c[2]);
};

module.exports = async (req, res) => {
  const out = (code, o) => res.status(code).json(o);
  res.setHeader('Cache-Control', 'no-store');
  const a = txt(new URL(req.url, 'http://x').searchParams.get('a'), 20);
  const from = req.headers['sec-fetch-site'];
  if (from && from !== 'same-origin') return out(403, { erreur: 'refus' });
  const post = req.method === 'POST';
  if (post && !/^application\/json/.test(req.headers['content-type'] || '')) return out(415, { erreur: 'format' });
  if (!DB().url || !DB().tok) return out(503, { erreur: 'base' });
  const b = post && req.body && typeof req.body === 'object' ? req.body : {};
  try {
    /* --- public --- */
    if (a === 'annonce' && !post) { const [v] = await db(['GET', 'annonce']); return out(200, { annonce: txt(v, 500) }); }
    if (a === 'stat' && post) {
      if (!['visites', 'appels', 'minutes'].includes(b.k)) return out(400, { erreur: 'donnee' });
      if (!await limit('ls:' + who(req), 300, 3600)) return out(429, { erreur: 'trop' });
      const k = 'jour:' + day(); await db(['HINCRBY', k, b.k, 1], ['EXPIRE', k, 400 * 86400]); return out(200, { ok: true });
    }
    if (a === 'avis' && post) {
      const m = txt(b.texte, 1000), n = Math.min(5, Math.max(0, Math.round(Number(b.note)) || 0));
      if (!m && !n) return out(400, { erreur: 'vide' });
      if (!await limit('la:' + who(req), 5, 3600)) return out(429, { erreur: 'trop' });
      const [total] = await db(['HLEN', 'avis']); if (total >= 1000) return out(507, { erreur: 'plein' });
      await db(['HSET', 'avis', crypto.randomUUID(), JSON.stringify({ t: Date.now(), nom: txt(b.nom, 40), note: n, texte: m, langue: txt(b.langue, 5), v: txt(b.v, 8) })]);
      return out(200, { ok: true });
    }
    /* --- administration --- */
    if (PASS().length < 12) return out(503, { erreur: 'motdepasse' });
    const cookie = (v, age) => res.setHeader('Set-Cookie', 'rmuss_admin=' + v + '; Path=/api/app; HttpOnly; Secure; SameSite=Strict; Max-Age=' + age);
    if (a === 'entrer' && post) {
      if (!await limit('lp:' + who(req), 8, 900) || !await limit('lp:tous', 60, 900)) return out(429, { erreur: 'trop' });
      if (!same(txt(b.mdp, 200), PASS().trim())) return out(401, { erreur: 'mdp' });
      const t = String(Date.now() + 12 * 3600e3); cookie(t + '.' + hmac(t), 12 * 3600);
      await db(['DEL', 'lp:' + who(req)]); return out(200, { ok: true });
    }
    if (a === 'sortir' && post) { cookie('x', 0); return out(200, { ok: true }); }
    if (!logged(req)) return out(401, { erreur: 'connexion' });
    if (a === 'tout' && !post) {
      const days = Array.from({ length: 30 }, (_, i) => day(29 - i));
      const r = await db(['HGETALL', 'avis'], ['HGETALL', 'abonnes'], ['GET', 'annonce'], ...days.map(d => ['HGETALL', 'jour:' + d]));
      return out(200, { avis: list(r[0]).sort((x, y) => y.t - x.t), abonnes: list(r[1]), annonce: r[2] || '', jours: days.map((d, i) => ({ d, ...obj(r[i + 3]) })) });
    }
    if (a === 'publier' && post) { const t = txt(b.texte, 500); await db(t ? ['SET', 'annonce', t] : ['DEL', 'annonce']); return out(200, { ok: true }); }
    if (a === 'effacer' && post) { if (!['avis', 'abonnes'].includes(b.quoi)) return out(400, { erreur: 'donnee' }); await db(['HDEL', b.quoi, txt(b.id, 60)]); return out(200, { ok: true }); }
    if (a === 'abonne' && post) {
      const date = /^\d{4}-\d\d-\d\d$/, x = { nom: txt(b.nom, 60), contact: txt(b.contact, 60), montant: Math.max(0, Math.round(Number(b.montant)) || 0), paye: txt(b.paye, 10), fin: txt(b.fin, 10) };
      if (!x.nom || !date.test(x.paye) || !date.test(x.fin) || x.fin < x.paye) return out(400, { erreur: 'donnee' });
      const id = /^[0-9a-f-]{36}$/.test(b.id) ? b.id : crypto.randomUUID();
      await db(['HSET', 'abonnes', id, JSON.stringify(x)]); return out(200, { ok: true, id });
    }
    return out(404, { erreur: 'inconnu' });
  } catch (e) { return out(502, { erreur: 'base' }); }
};
