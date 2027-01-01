// Donne à l'appli l'accès au serveur relais. Les clés restent dans Vercel, jamais ici.
module.exports = async (req, res) => {
  const app = (process.env.METERED_APP || '').trim().replace(/^https?:\/\//, '').replace(/\.metered\.live.*$/, '');
  const key = (process.env.METERED_API_KEY || '').trim();
  const from = req.headers['sec-fetch-site'];
  res.setHeader('Cache-Control', 'no-store');
  if (from && from !== 'same-origin' && from !== 'none') return res.status(403).json({ relais: 'refus' });
  if (!app || !key) return res.status(503).json({ relais: 'cles absentes dans Vercel' });
  try {
    const r = await fetch('https://' + app + '.metered.live/api/v1/turn/credentials?apiKey=' + encodeURIComponent(key));
    const list = await r.json();
    if (!r.ok || !Array.isArray(list) || !list.length) return res.status(502).json({ relais: 'nom ou cle incorrects' });
    if (from !== 'same-origin') return res.status(200).json({ relais: 'OK', serveurs: list.length });
    return res.status(200).json(list);
  } catch (e) {
    return res.status(502).json({ relais: 'nom incorrect ou service injoignable' });
  }
};
