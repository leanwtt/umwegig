// Passwortschutz (HTTP Basic Auth) vor der statischen Seite.
// Das Passwort liegt als geheimer Wert SITE_PASSWORD bei Cloudflare, nicht im Code.
// Benutzername: umwegig (fest im Code).
const enc = new TextEncoder();
const USER = 'umwegig';

async function same(a, b) {
  // Zeitkonstanter Vergleich über Hashes
  const [x, y] = await Promise.all([crypto.subtle.digest('SHA-256', enc.encode(a)), crypto.subtle.digest('SHA-256', enc.encode(b))]);
  const A = new Uint8Array(x), B = new Uint8Array(y);
  let d = 0;
  for (let i = 0; i < A.length; i++) d |= A[i] ^ B[i];
  return d === 0;
}

export default {
  async fetch(request, env) {
    if (!env.SITE_PASSWORD) {
      return new Response('Passwortschutz ist nicht eingerichtet (SITE_PASSWORD fehlt).', { status: 503 });
    }
    const h = request.headers.get('Authorization') || '';
    if (h.startsWith('Basic ')) {
      let user = '', pw = '';
      try {
        const dec = new TextDecoder().decode(Uint8Array.from(atob(h.slice(6)), c => c.charCodeAt(0)));
        const i = dec.indexOf(':');
        user = dec.slice(0, i);
        pw = dec.slice(i + 1);
      } catch {}
      const okUser = await same(user, USER), okPw = await same(pw, env.SITE_PASSWORD);
      if (okUser && okPw) return env.ASSETS.fetch(request);
    }
    return new Response('Bitte anmelden.', {
      status: 401,
      headers: { 'WWW-Authenticate': 'Basic realm="Umwegig", charset="UTF-8"', 'Cache-Control': 'no-store' }
    });
  }
};
