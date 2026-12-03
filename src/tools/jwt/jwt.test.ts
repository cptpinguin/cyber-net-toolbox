import { describe, expect, it } from 'vitest';
import { bytesToBase64Url, utf8Encode } from '../../lib/bytes';
import { inspectJwt, normalizeToken } from './jwt';

const NOW = 1_800_000_000;
const seg = (value: unknown) => bytesToBase64Url(utf8Encode(JSON.stringify(value)));
const sig = (bytes: number) => bytesToBase64Url(new Uint8Array(bytes).fill(7));
const token = (header: unknown, payload: unknown, signatureBytes = 32) => `${seg(header)}.${seg(payload)}.${sig(signatureBytes)}`;

const good = { sub: 'alice', aud: 'api', iat: NOW - 60, exp: NOW + 3600 };

const inspect = (t: string) => {
  const r = inspectJwt(t, NOW);
  if (!r.ok) throw new Error(r.error);
  return r.value;
};
const titles = (t: string) => inspect(t).findings.map((f) => `${f.severity}:${f.title}`).join('\n');

describe('décodage', () => {
  it('décode header et payload', () => {
    const r = inspect(token({ alg: 'HS256', typ: 'JWT' }, good));
    expect(r.kind).toBe('JWS');
    expect(r.header).toEqual({ alg: 'HS256', typ: 'JWT' });
    expect(r.payload).toEqual(good);
    expect(r.payloadText).toContain('"sub": "alice"');
    expect(r.signatureLength).toBe(32);
  });

  it('retire le préfixe Bearer et les retours à la ligne', () => {
    const t = token({ alg: 'HS256' }, good);
    expect(normalizeToken(`  Bearer ${t.slice(0, 10)}\n${t.slice(10)} `)).toBe(t);
  });

  it('décode un payload UTF-8 (accents, emoji)', () => {
    expect(inspect(token({ alg: 'HS256' }, { ...good, name: 'Élève 😀' })).payload?.['name']).toBe('Élève 😀');
  });

  it.each([
    ['', /Collez/],
    ['abc', /segment/],
    ['a.b', /segment/],
    ['a.b.c.d', /segment/],
    ['!!!.e30.', /En-tête/],
    [`${bytesToBase64Url(utf8Encode('pas du json'))}.e30.`, /JSON invalide/],
    [`${seg([1, 2])}.e30.`, /objet JSON/],
    [`${seg({ alg: 'HS256' })}.e30.@@`, /Signature/],
  ])('rejette %j', (input, message) => {
    const r = inspectJwt(input, NOW);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(message);
  });

  it('une charge XSS dans un claim reste une donnée (chaîne JSON)', () => {
    const r = inspect(token({ alg: 'HS256' }, { ...good, name: '<img src=x onerror=alert(1)>' }));
    expect(r.payloadText).toContain('<img src=x onerror=alert(1)>');
  });
});

describe('algorithme', () => {
  it.each(['none', 'None', 'NONE', 'nOnE'])('alg "%s" est critique', (alg) => {
    const r = inspect(`${seg({ alg })}.${seg(good)}.`);
    expect(r.findings[0]?.severity).toBe('danger');
    expect(r.findings[0]?.title).toContain(alg);
  });

  it('signale la casse inhabituelle de "none" comme contournement', () => {
    const r = inspect(`${seg({ alg: 'NoNe' })}.${seg(good)}.`);
    expect(r.findings[0]?.detail).toMatch(/contournement/);
  });

  it('signale une signature présente avec alg none', () => {
    expect(titles(`${seg({ alg: 'none' })}.${seg(good)}.${sig(32)}`)).toMatch(/Signature présente malgré/);
  });

  it('HS256 : information sur le secret partagé et la confusion RS/HS', () => {
    expect(titles(token({ alg: 'HS256' }, good))).toMatch(/info:HS256 : signature symétrique/);
  });

  it('ES256 avec une signature de 64 octets est conforme', () => {
    expect(titles(token({ alg: 'ES256' }, good, 64))).toMatch(/ok:ES256/);
    expect(titles(token({ alg: 'ES256' }, good, 64))).not.toMatch(/incohérente/);
  });

  it.each([['HS256', 20], ['HS512', 32], ['ES256', 70], ['EdDSA', 32]])(
    '%s avec %d octets de signature : incohérence détectée',
    (alg, bytes) => expect(titles(token({ alg }, good, bytes))).toMatch(/incohérente/),
  );

  it('RS256 avec une clé de 1024 bits est faible', () => {
    expect(titles(token({ alg: 'RS256' }, good, 128))).toMatch(/Clé RSA de 1024 bits/);
    expect(titles(token({ alg: 'RS256' }, good, 256))).not.toMatch(/Clé RSA/);
  });

  it('signature vide avec un algorithme réel', () => {
    expect(titles(`${seg({ alg: 'RS256' })}.${seg(good)}.`)).toMatch(/danger:Signature vide/);
  });

  it('algorithme absent ou inconnu', () => {
    expect(titles(token({ typ: 'JWT' }, good))).toMatch(/danger:Paramètre "alg" absent/);
    expect(titles(token({ alg: 'HS1' }, good))).toMatch(/warning:Algorithme "HS1"/);
  });
});

describe('paramètres d\'en-tête dangereux', () => {
  it('jwk embarqué', () => expect(titles(token({ alg: 'RS256', jwk: { kty: 'RSA' } }, good, 256))).toMatch(/jwk/));
  it('jku et x5u', () => {
    const t = titles(token({ alg: 'RS256', jku: 'https://evil.example/k', x5u: 'https://evil.example/c' }, good, 256));
    expect(t).toMatch(/"jku"/);
    expect(t).toMatch(/"x5u"/);
  });
  it.each(['../../dev/null', "x' OR '1'='1", 'key;id'])('kid suspect %j', (kid) => {
    expect(titles(token({ alg: 'HS256', kid }, good))).toMatch(/kid/);
  });
  it('kid ordinaire accepté', () => {
    expect(titles(token({ alg: 'HS256', kid: '2026-12-key-01' }, good))).not.toMatch(/kid/);
  });
});

describe('dates et statut', () => {
  it('valide', () => expect(inspect(token({ alg: 'HS256' }, good)).status).toBe('valid'));
  it('expiré (exp <= maintenant)', () => {
    expect(inspect(token({ alg: 'HS256' }, { ...good, exp: NOW })).status).toBe('expired');
  });
  it('pas encore valide (nbf > maintenant)', () => {
    expect(inspect(token({ alg: 'HS256' }, { ...good, nbf: NOW + 600 })).status).toBe('not-yet-valid');
  });
  it('sans expiration', () => {
    const r = inspect(token({ alg: 'HS256' }, { sub: 'x', aud: 'a' }));
    expect(r.status).toBe('no-expiry');
    expect(r.findings.some((f) => f.title.includes('Aucune expiration'))).toBe(true);
  });
  it('extrait exp, nbf, iat', () => {
    const r = inspect(token({ alg: 'HS256' }, { ...good, nbf: NOW - 10 }));
    expect(r.timeClaims.map((c) => c.name)).toEqual(['exp', 'nbf', 'iat']);
  });
  it('détecte des millisecondes', () => {
    expect(titles(token({ alg: 'HS256' }, { ...good, exp: NOW * 1000 }))).toMatch(/millisecondes/);
  });
  it('signale une date non numérique', () => {
    expect(titles(token({ alg: 'HS256' }, { ...good, exp: '1800003600' }))).toMatch(/n'est pas un nombre/);
  });
  it('signale un iat dans le futur et une durée excessive', () => {
    expect(titles(token({ alg: 'HS256' }, { ...good, iat: NOW + 3600, exp: NOW + 7200 }))).toMatch(/futur/);
    expect(titles(token({ alg: 'HS256' }, { ...good, exp: NOW + 90 * 86_400 }))).toMatch(/30 jours/);
  });
});

describe('payload', () => {
  it('signale des données sensibles en clair', () => {
    expect(titles(token({ alg: 'HS256' }, { ...good, password: 'x', api_key: 'y' }))).toMatch(/danger:Donnée sensible.*password, api_key/);
  });
  it('signale l\'absence d\'audience', () => {
    const { aud: _aud, ...noAud } = good;
    expect(titles(token({ alg: 'HS256' }, noAud))).toMatch(/audience/);
  });
  it('payload non JSON', () => {
    const t = `${seg({ alg: 'HS256' })}.${bytesToBase64Url(utf8Encode('hello'))}.${sig(32)}`;
    const r = inspect(t);
    expect(r.payload).toBeNull();
    expect(r.payloadText).toBe('hello');
  });
  it('padding signalé', () => {
    // 32 octets -> 43 caractères Base64URL : un "=" complète à 44 (multiple de 4).
    expect(titles(`${seg({ alg: 'HS256' })}.${seg(good)}.${sig(32)}=`)).toMatch(/Padding/);
    // Un "=" qui ne complète pas un multiple de 4 rend le segment invalide.
    expect(inspectJwt(`${seg({ alg: 'HS256' })}.${seg(good)}.${sig(32)}==`, NOW).ok).toBe(false);
  });
});

describe('JWE', () => {
  it('décode uniquement l\'en-tête', () => {
    const r = inspect(`${seg({ alg: 'RSA-OAEP-256', enc: 'A256GCM' })}.a.b.c.d`);
    expect(r.kind).toBe('JWE');
    expect(r.payloadText).toBeNull();
  });
  it('signale RSA1_5', () => {
    const r = inspect(`${seg({ alg: 'RSA1_5', enc: 'A128CBC-HS256' })}.a.b.c.d`);
    expect(r.findings.find((f) => f.title.includes('RSA1_5'))?.detail).toMatch(/Bleichenbacher/);
  });
});
