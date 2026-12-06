const L = require('./_lib.js');

// Visit totals for every site, read by mohave.wtf.
module.exports = async function (req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 'public, max-age=300');
  try {
    const out = await L.redis([['HGETALL', 'visits']]);
    const raw = out[0] || [], visits = {};
    for (let i = 0; i < raw.length; i += 2) visits[raw[i]] = Number(raw[i + 1]);
    L.send(res, 200, { ok: true, visits: visits });
  } catch (e) {
    L.fail(res, 503, 'service_unavailable');
  }
};
