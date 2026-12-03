import { describe, expect, it } from 'vitest';
import {
  AMBIGUOUS, PASSWORD_LENGTH, SYMBOLS, analyzePassword, countWithEveryClass, generateKey, generatePassphrase,
  generatePassword, inspectUuid, log2BigInt, passwordClasses, randomBelow, strengthOf, uuidV4,
  type PasswordOptions, type RandomSource,
} from './secrets';
import { WORDLIST } from './wordlist';

/** Source déterministe : renvoie successivement les valeurs fournies (puis boucle). */
function scripted(values: readonly number[]): RandomSource {
  let index = 0;
  return {
    fill(array) {
      for (let i = 0; i < array.length; i += 1) {
        array[i] = values[index % values.length]!;
        index += 1;
      }
    },
  };
}

/** Générateur pseudo-aléatoire reproductible (xorshift32), réservé aux tests. */
function seeded(seed = 0x2545f491): RandomSource {
  let state = seed >>> 0;
  const next = (): number => {
    state ^= state << 13; state >>>= 0;
    state ^= state >>> 17;
    state ^= state << 5; state >>>= 0;
    return state;
  };
  return {
    fill(array) {
      for (let i = 0; i < array.length; i += 1) array[i] = array instanceof Uint8Array ? next() & 0xff : next();
    },
  };
}

const PW: PasswordOptions = { length: 20, lower: true, upper: true, digits: true, symbols: true, excludeAmbiguous: false };
const value = <T>(r: { ok: true; value: T } | { ok: false; error: string }): T => {
  if (!r.ok) throw new Error(r.error);
  return r.value;
};

describe('secrets : tirage sans biais', () => {
  it('rejette les valeurs au-delà du plus grand multiple de la borne', () => {
    // 2^32 % 3 = 1 : la valeur 2^32 − 1 doit être rejetée, puis 7 donne 7 % 3 = 1.
    expect(randomBelow(3, scripted([2 ** 32 - 1, 7]))).toBe(1);
    expect(randomBelow(3, scripted([2 ** 32 - 2]))).toBe((2 ** 32 - 2) % 3);
  });
  it('refuse une borne invalide', () => {
    expect(() => randomBelow(0, seeded())).toThrow(RangeError);
    expect(() => randomBelow(1.5, seeded())).toThrow(RangeError);
  });
  it('couvre uniformément un petit alphabet', () => {
    const source = seeded();
    const counts = new Array<number>(6).fill(0);
    for (let i = 0; i < 60_000; i += 1) counts[randomBelow(6, source)]! += 1;
    for (const c of counts) expect(Math.abs(c - 10_000)).toBeLessThan(500);
  });
  it('utilise crypto.getRandomValues par défaut', () => {
    const a = generateKey(256, 'hex');
    const b = generateKey(256, 'hex');
    expect(a.value).toMatch(/^[0-9a-f]{64}$/);
    expect(a.value).not.toBe(b.value);
  });
});

describe('secrets : entropie', () => {
  it('calcule log2 au-delà de la précision des flottants', () => {
    expect(log2BigInt(1n << 200n)).toBeCloseTo(200, 9);
    expect(log2BigInt(1024n)).toBe(10);
    expect(log2BigInt(0n)).toBe(Number.NEGATIVE_INFINITY);
  });
  it('compte exactement les mots de passe contenant chaque classe (inclusion-exclusion)', () => {
    // Longueur 2, classes {a} et {b} : seuls « ab » et « ba » conviennent.
    expect(countWithEveryClass(2, [1, 1])).toBe(2n);
    // Longueur 3, classes de 2 et 1 : 3^3 − 2^3 − 1^3 = 18.
    expect(countWithEveryClass(3, [2, 1])).toBe(18n);
    // Une seule classe : N^L.
    expect(countWithEveryClass(4, [10])).toBe(10_000n);
  });
});

describe('secrets : mots de passe', () => {
  it('respecte la longueur et contient chaque type coché', () => {
    const source = seeded();
    for (let i = 0; i < 50; i += 1) {
      const pw = value(generatePassword({ ...PW, length: 8 }, source)).value;
      expect(pw).toHaveLength(8);
      expect(pw).toMatch(/[a-z]/);
      expect(pw).toMatch(/[A-Z]/);
      expect(pw).toMatch(/[0-9]/);
      expect([...pw].some((c) => SYMBOLS.includes(c))).toBe(true);
    }
  });
  it('n\'utilise aucun caractère problématique pour un shell', () => {
    for (const c of ['\'', '"', '\\', '`', ' ']) expect(SYMBOLS).not.toContain(c);
  });
  it('exclut les caractères ambigus sur demande', () => {
    const classes = passwordClasses({ ...PW, excludeAmbiguous: true }).join('');
    for (const c of AMBIGUOUS) expect(classes).not.toContain(c);
    const pw = value(generatePassword({ ...PW, length: 128, excludeAmbiguous: true }, seeded())).value;
    for (const c of AMBIGUOUS) expect(pw).not.toContain(c);
  });
  it('donne une entropie légèrement inférieure au maximum théorique', () => {
    const { bits } = value(generatePassword(PW, seeded()));
    const max = 20 * Math.log2(26 + 26 + 10 + SYMBOLS.length);
    expect(bits).toBeLessThan(max);
    expect(bits).toBeGreaterThan(max - 1);
  });
  it('refuse une longueur hors bornes ou aucun type coché', () => {
    expect(generatePassword({ ...PW, length: PASSWORD_LENGTH.min - 1 }, seeded()).ok).toBe(false);
    expect(generatePassword({ ...PW, length: PASSWORD_LENGTH.max + 1 }, seeded()).ok).toBe(false);
    expect(generatePassword({ ...PW, lower: false, upper: false, digits: false, symbols: false }, seeded()).ok).toBe(false);
  });
});

describe('secrets : phrases de passe', () => {
  it('liste de mots intègre : 1296 mots uniques, minuscules sans accent', () => {
    expect(WORDLIST).toHaveLength(1296);
    expect(new Set(WORDLIST).size).toBe(1296);
    for (const w of WORDLIST) expect(w).toMatch(/^[a-z]{3,10}$/);
  });
  it('assemble le nombre de mots demandé avec le séparateur', () => {
    const { value: phrase, bits } = value(generatePassphrase({ words: 6, separator: '-', capitalize: false, digit: false }, seeded()));
    const words = phrase.split('-');
    expect(words).toHaveLength(6);
    for (const w of words) expect(WORDLIST).toContain(w);
    expect(bits).toBeCloseTo(6 * Math.log2(1296), 9);
  });
  it('compte le chiffre ajouté, pas les majuscules', () => {
    const plain = value(generatePassphrase({ words: 5, separator: ' ', capitalize: true, digit: false }, seeded()));
    expect(plain.value.split(' ').every((w) => /^[A-Z][a-z]+$/.test(w))).toBe(true);
    expect(plain.bits).toBeCloseTo(5 * Math.log2(1296), 9);
    const withDigit = value(generatePassphrase({ words: 5, separator: ' ', capitalize: false, digit: true }, seeded()));
    expect(withDigit.value).toMatch(/[0-9]/);
    expect(withDigit.bits).toBeCloseTo(5 * Math.log2(1296) + Math.log2(10) + Math.log2(5), 9);
  });
  it('refuse moins de 4 ou plus de 12 mots', () => {
    expect(generatePassphrase({ words: 3, separator: '-', capitalize: false, digit: false }, seeded()).ok).toBe(false);
    expect(generatePassphrase({ words: 13, separator: '-', capitalize: false, digit: false }, seeded()).ok).toBe(false);
  });
});

describe('secrets : clés et UUID', () => {
  it.each([
    [128, 'hex', /^[0-9a-f]{32}$/],
    [256, 'base64', /^[A-Za-z0-9+/]{43}=$/],
    [512, 'base64url', /^[A-Za-z0-9_-]{86}$/],
  ] as const)('clé de %i bits en %s', (bits, format, pattern) => {
    const key = generateKey(bits, format, seeded());
    expect(key.value).toMatch(pattern);
    expect(key.bits).toBe(bits);
  });
  it('produit un UUID v4 conforme (version et variante)', () => {
    const source = seeded();
    for (let i = 0; i < 100; i += 1) {
      const id = uuidV4(source).value;
      expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
      expect(value(inspectUuid(id))).toMatchObject({ version: 4, variant: 'rfc', special: null, timestampMs: null });
    }
    expect(uuidV4(source).bits).toBe(122);
  });
  it('fixe les bits même si l\'aléa vaut 0xff partout', () => {
    expect(uuidV4(scripted([0xff])).value).toBe('ffffffff-ffff-4fff-bfff-ffffffffffff');
  });
  it('lit la date d\'un UUID v7 et v1 (exemples de la RFC 9562, annexe A)', () => {
    const v7 = value(inspectUuid('017F22E2-79B0-7CC3-98C4-DC0C0C07398F'));
    expect(v7.version).toBe(7);
    expect(new Date(v7.timestampMs!).toISOString()).toBe('2022-02-22T19:22:22.000Z');
    const v1 = value(inspectUuid('C232AB00-9414-11EC-B3C8-9F6BDECED846'));
    expect(v1.version).toBe(1);
    expect(new Date(v1.timestampMs!).toISOString()).toBe('2022-02-22T19:22:22.000Z');
    const v6 = value(inspectUuid('1EC9414C-232A-6B00-B3C8-9F6BDECED846'));
    expect(new Date(v6.timestampMs!).toISOString()).toBe('2022-02-22T19:22:22.000Z');
  });
  it('reconnaît le nil, le max, les accolades et le préfixe urn', () => {
    expect(value(inspectUuid('00000000-0000-0000-0000-000000000000')).special).toBe('nil');
    expect(value(inspectUuid('FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF')).special).toBe('max');
    expect(inspectUuid('{123e4567-e89b-42d3-a456-426614174000}').ok).toBe(true);
    expect(inspectUuid('urn:uuid:123e4567-e89b-42d3-a456-426614174000').ok).toBe(true);
    expect(inspectUuid('123e4567e89b42d3a456426614174000').ok).toBe(false);
  });
});

describe('secrets : analyse d\'un mot de passe', () => {
  it('applique les seuils de force en bits', () => {
    expect(strengthOf(64.9)).toBe('tres-faible');
    expect(strengthOf(65)).toBe('faible');
    expect(strengthOf(80)).toBe('moyen');
    expect(strengthOf(100)).toBe('fort');
  });
  it('rétrograde les mots de passe courants, même longs ou suffixés', () => {
    const a = analyzePassword('azertyuiop');
    expect(a.level).toBe('tres-faible');
    expect(a.findings.some((f) => f.severity === 'danger')).toBe(true);
    expect(analyzePassword('Password1!').findings.some((f) => f.severity === 'danger')).toBe(true);
  });
  it('détecte suites, répétitions, années et chiffres seuls', () => {
    const titles = (pw: string) => analyzePassword(pw).findings.map((f) => f.title);
    expect(titles('xQ7!abcd#Lm9')).toContain('Suite prévisible (abcd, 1234, azer…)');
    expect(titles('xQ7!aaaa#Lm9')).toContain('Caractère répété trois fois ou plus');
    expect(titles('Toulouse1987!')).toContain('Contient une année');
    expect(titles('80421973')).toContain('Uniquement des chiffres');
  });
  it('calcule taille d\'alphabet et entropie maximale', () => {
    const a = analyzePassword('aB3$');
    expect(a.pool).toBe(26 + 26 + 10 + 33);
    expect(a.bits).toBeCloseTo(4 * Math.log2(95), 9);
    expect(analyzePassword('').bits).toBe(0);
  });
  it('juge fort un secret généré de 20 caractères', () => {
    const pw = value(generatePassword(PW, seeded())).value;
    expect(analyzePassword(pw).bits).toBeGreaterThan(100);
  });
});
