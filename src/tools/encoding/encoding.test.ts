import { describe, expect, it } from 'vitest';
import { utf8Encode } from '../../lib/bytes';
import { decodeText, digestAll, digestHex, encodeText, matchDigest, normalizeDigest } from './encoding';

describe('encodeText', () => {
  it.each([
    ['base64', 'Cyber-Net é', 'Q3liZXItTmV0IMOp'],
    ['base64url', '??>>', 'Pz8-Pg'],
    ['hex', 'AZ é', '415a20c3a9'],
    ['url', 'a b&c=d/é', 'a%20b%26c%3Dd%2F%C3%A9'],
  ] as const)('%s', (format, input, expected) => {
    expect(encodeText(input, format)).toEqual({ ok: true, value: expected });
  });
  it('refuse un substitut UTF-16 isolé en encodage URL', () => {
    expect(encodeText('\uD800', 'url').ok).toBe(false);
  });
});

describe('decodeText', () => {
  it('aller-retour pour chaque format', () => {
    const sample = 'Pare-feu : 192.168.1.0/24 & ✓';
    for (const format of ['base64', 'base64url', 'url', 'hex'] as const) {
      const encoded = encodeText(sample, format);
      if (!encoded.ok) throw new Error(encoded.error);
      const decoded = decodeText(encoded.value, format);
      expect(decoded.ok && decoded.value.text).toBe(sample);
    }
  });
  it('signale un contenu binaire et fournit l\'hexadécimal', () => {
    const r = decodeText('/w==', 'base64');
    expect(r).toEqual({ ok: true, value: { text: null, hex: 'ff', byteLength: 1 } });
  });
  it.each([['%E0%A4%A', 'url'], ['%ZZ', 'url'], ['abc', 'hex'], ['@@', 'base64']] as const)('rejette %j (%s)', (input, format) => {
    expect(decodeText(input, format).ok).toBe(false);
  });
  it('décode une charge XSS en texte brut, sans l\'interpréter', () => {
    const payload = '<script>alert(1)</script>';
    const encoded = encodeText(payload, 'base64');
    if (!encoded.ok) throw new Error();
    expect(decodeText(encoded.value, 'base64')).toMatchObject({ ok: true, value: { text: payload } });
  });
});

describe('empreintes : vecteurs FIPS 180-4 (NIST)', () => {
  it('SHA-256("abc")', async () => {
    expect(await digestHex('SHA-256', utf8Encode('abc'))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });
  it('SHA-384("abc")', async () => {
    expect(await digestHex('SHA-384', utf8Encode('abc'))).toBe(
      'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7',
    );
  });
  it('SHA-512("abc")', async () => {
    expect(await digestHex('SHA-512', utf8Encode('abc'))).toBe(
      'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
    );
  });
  it('SHA-256 de la chaîne vide', async () => {
    expect(await digestHex('SHA-256', new Uint8Array())).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  });
  it('"abc" et "abc\\n" (echo sans -n) donnent des empreintes différentes', async () => {
    const all = await digestAll(utf8Encode('abc'));
    expect(all['SHA-256']).not.toBe(await digestHex('SHA-256', utf8Encode('abc\n')));
  });
});

describe('vérification d\'une empreinte attendue', () => {
  const digests = {
    'SHA-256': 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    'SHA-384': 'aa',
    'SHA-512': 'bb',
  };
  it('normalise la sortie de sha256sum', () => {
    expect(normalizeDigest('BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD  debian.iso')).toBe(digests['SHA-256']);
  });
  it('identifie l\'algorithme correspondant', () => {
    expect(matchDigest(digests['SHA-256'].toUpperCase(), digests)).toBe('SHA-256');
  });
  it('ne correspond pas à une empreinte différente', () => {
    expect(matchDigest('0'.repeat(64), digests)).toBeNull();
  });
  it('signale une saisie non hexadécimale', () => {
    expect(matchDigest('pas-une-empreinte', digests)).toBe('invalid');
  });
});
