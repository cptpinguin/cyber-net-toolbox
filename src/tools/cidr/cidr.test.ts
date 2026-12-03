import { describe, expect, it } from 'vitest';
import {
  IPV4_MAX, classOf, classifyScope, computeSubnet, formatIPv4, maskToPrefix, parseCidrInput,
  parseIPv4, parseNetwork, parsePrefixOrMask, prefixToMask, splitBinary, toBinary,
} from './cidr';

const ip = (text: string): number => {
  const r = parseIPv4(text);
  if (!r.ok) throw new Error(r.error);
  return r.value;
};
const subnet = (text: string) => {
  const r = parseCidrInput(text);
  if (!r.ok) throw new Error(r.error);
  return computeSubnet(r.value.address, r.value.prefix);
};
const fmt = (n: number | null) => (n === null ? null : formatIPv4(n));

describe('parseIPv4', () => {
  it.each([
    ['0.0.0.0', 0],
    ['127.0.0.1', 0x7f000001],
    ['128.0.0.0', 0x80000000],
    ['192.168.1.10', 0xc0a8010a],
    ['255.255.255.255', IPV4_MAX],
    ['  10.0.0.1  ', 0x0a000001],
  ])('%s -> %d', (text, expected) => expect(ip(text)).toBe(expected));

  it('ne produit jamais de valeur négative au-delà de 127.255.255.255', () => {
    for (const text of ['128.0.0.1', '192.168.0.1', '200.1.2.3', '224.0.0.1', '255.255.255.254']) {
      expect(ip(text)).toBeGreaterThan(0x7fffffff);
    }
  });

  it.each([
    '', '1.2.3', '1.2.3.4.5', '256.0.0.1', '1.2.3.-1', '01.2.3.4', '1.2.3.010', '1..3.4',
    '0x7f.0.0.1', '1.2.3. 4', ' 1. 2.3.4', '1e2.0.0.1', '::1', 'fe80::1', '1.2.3.4/24', 'abc',
  ])('rejette %j', (text) => {
    expect(parseIPv4(text).ok).toBe(false);
  });

  it('formatIPv4 est l\'inverse de parseIPv4', () => {
    for (const text of ['0.0.0.0', '10.20.30.40', '172.16.254.1', '255.255.255.255', '128.0.0.0']) {
      expect(formatIPv4(ip(text))).toBe(text);
    }
  });
});

describe('masques', () => {
  it.each([
    [0, '0.0.0.0'],
    [1, '128.0.0.0'],
    [8, '255.0.0.0'],
    [12, '255.240.0.0'],
    [24, '255.255.255.0'],
    [31, '255.255.255.254'],
    [32, '255.255.255.255'],
  ])('/%d -> %s', (prefix, mask) => expect(formatIPv4(prefixToMask(prefix))).toBe(mask));

  it('/0 donne 0.0.0.0 malgré le décalage modulo 32 de JavaScript', () => {
    expect(IPV4_MAX << 32).toBe(-1); // démonstration du piège
    expect(prefixToMask(0)).toBe(0);
  });

  it('prefixToMask refuse un préfixe hors plage', () => {
    expect(() => prefixToMask(33)).toThrow(RangeError);
    expect(() => prefixToMask(-1)).toThrow(RangeError);
    expect(() => prefixToMask(24.5)).toThrow(RangeError);
  });

  it('maskToPrefix est l\'inverse de prefixToMask pour les 33 préfixes', () => {
    for (let p = 0; p <= 32; p += 1) expect(maskToPrefix(prefixToMask(p))).toBe(p);
  });

  it.each(['255.0.255.0', '0.0.0.255', '255.255.255.1', '127.0.0.0'])('détecte le masque non contigu %s', (m) => {
    expect(maskToPrefix(ip(m))).toBeNull();
  });

  it.each([
    ['24', 24], ['/24', 24], ['0', 0], ['/32', 32], ['255.255.255.0', 24], ['255.255.255.252', 30], ['0.0.0.0', 0],
  ])('parsePrefixOrMask(%j) = %d', (text, expected) => {
    expect(parsePrefixOrMask(text)).toEqual({ ok: true, value: expected });
  });

  it.each(['33', '-1', '024', '24a', '255.0.255.0', '', 'abc'])('parsePrefixOrMask rejette %j', (text) => {
    expect(parsePrefixOrMask(text).ok).toBe(false);
  });

  it('suggère le masque correspondant quand on saisit un wildcard', () => {
    const r = parsePrefixOrMask('0.0.0.255');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toContain('255.255.255.0');
  });
});

describe('parseCidrInput / parseNetwork', () => {
  it.each([
    '192.168.1.10/24', '192.168.1.10 / 24', '192.168.1.10 255.255.255.0', '192.168.1.10/255.255.255.0',
  ])('accepte %j', (text) => {
    expect(parseCidrInput(text)).toEqual({ ok: true, value: { address: ip('192.168.1.10'), prefix: 24 } });
  });

  it('signale explicitement un préfixe manquant', () => {
    const r = parseCidrInput('192.168.1.10');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(/Préfixe manquant/);
  });

  it.each(['', '/24', '192.168.1.10/24/8', '192.168.1.300/24', '192.168.1.10/33'])('rejette %j', (text) => {
    expect(parseCidrInput(text).ok).toBe(false);
  });

  it('parseNetwork : une adresse seule vaut /32', () => {
    expect(parseNetwork('10.0.0.5')).toEqual({ ok: true, value: { address: ip('10.0.0.5'), prefix: 32 } });
    expect(parseNetwork('10.0.0.0/8')).toEqual({ ok: true, value: { address: ip('10.0.0.0'), prefix: 8 } });
  });
});

describe('computeSubnet : cas nominaux', () => {
  it('192.168.1.10/24', () => {
    const s = subnet('192.168.1.10/24');
    expect(fmt(s.network)).toBe('192.168.1.0');
    expect(fmt(s.broadcast)).toBe('192.168.1.255');
    expect(fmt(s.firstHost)).toBe('192.168.1.1');
    expect(fmt(s.lastHost)).toBe('192.168.1.254');
    expect(fmt(s.mask)).toBe('255.255.255.0');
    expect(fmt(s.wildcard)).toBe('0.0.0.255');
    expect(s.totalAddresses).toBe(256);
    expect(s.usableHosts).toBe(254);
    expect(s.hostBitsSet).toBe(true);
    expect(s.ipClass).toBe('C');
    expect(s.scope.kind).toBe('private');
  });

  it('172.20.5.1/12 (masque non aligné sur un octet)', () => {
    const s = subnet('172.20.5.1/12');
    expect(fmt(s.network)).toBe('172.16.0.0');
    expect(fmt(s.broadcast)).toBe('172.31.255.255');
    expect(fmt(s.wildcard)).toBe('0.15.255.255');
    expect(s.usableHosts).toBe(1_048_574);
  });

  it('10.0.0.0/30 (lien de 2 hôtes classique)', () => {
    const s = subnet('10.0.0.0/30');
    expect([fmt(s.firstHost), fmt(s.lastHost), fmt(s.broadcast)]).toEqual(['10.0.0.1', '10.0.0.2', '10.0.0.3']);
    expect(s.usableHosts).toBe(2);
    expect(s.hostBitsSet).toBe(false);
  });
});

describe('computeSubnet : cas limites', () => {
  it('/0 couvre tout l\'espace IPv4', () => {
    const s = subnet('203.0.113.7/0');
    expect(fmt(s.network)).toBe('0.0.0.0');
    expect(fmt(s.broadcast)).toBe('255.255.255.255');
    expect(fmt(s.mask)).toBe('0.0.0.0');
    expect(fmt(s.wildcard)).toBe('255.255.255.255');
    expect(s.totalAddresses).toBe(4_294_967_296);
    expect(s.usableHosts).toBe(4_294_967_294);
    expect(fmt(s.firstHost)).toBe('0.0.0.1');
    expect(fmt(s.lastHost)).toBe('255.255.255.254');
  });

  it('/31 : deux adresses utilisables, pas de broadcast (RFC 3021)', () => {
    const s = subnet('192.0.2.1/31');
    expect(fmt(s.network)).toBe('192.0.2.0');
    expect(s.broadcast).toBeNull();
    expect([fmt(s.firstHost), fmt(s.lastHost)]).toEqual(['192.0.2.0', '192.0.2.1']);
    expect(s.totalAddresses).toBe(2);
    expect(s.usableHosts).toBe(2);
  });

  it('/32 : route hôte, une seule adresse', () => {
    const s = subnet('8.8.8.8/32');
    expect(fmt(s.network)).toBe('8.8.8.8');
    expect(s.broadcast).toBeNull();
    expect([fmt(s.firstHost), fmt(s.lastHost)]).toEqual(['8.8.8.8', '8.8.8.8']);
    expect(fmt(s.wildcard)).toBe('0.0.0.0');
    expect(s.usableHosts).toBe(1);
    expect(s.hostBitsSet).toBe(false);
  });

  it('255.255.255.255/32 reste positif et exact', () => {
    const s = subnet('255.255.255.255/32');
    expect(s.network).toBe(IPV4_MAX);
    expect(s.scope.label).toBe('Broadcast limité');
  });

  it('/1 sur la moitié haute de l\'espace', () => {
    const s = subnet('200.0.0.1/1');
    expect(fmt(s.network)).toBe('128.0.0.0');
    expect(fmt(s.broadcast)).toBe('255.255.255.255');
  });

  it('aucune valeur négative ni hors plage, pour tous les préfixes et des adresses hautes', () => {
    for (const text of ['128.0.0.0', '172.16.0.1', '192.168.255.255', '223.255.255.255', '255.255.255.255']) {
      for (let p = 0; p <= 32; p += 1) {
        const s = computeSubnet(ip(text), p);
        for (const value of [s.mask, s.wildcard, s.network, s.firstHost, s.lastHost, s.broadcast ?? 0]) {
          expect(Number.isInteger(value)).toBe(true);
          expect(value).toBeGreaterThanOrEqual(0);
          expect(value).toBeLessThanOrEqual(IPV4_MAX);
        }
        expect(s.firstHost).toBeLessThanOrEqual(s.lastHost);
        expect((s.mask + s.wildcard)).toBe(IPV4_MAX);
      }
    }
  });
});

describe('classification', () => {
  it.each([
    ['10.0.0.1', 'private'],
    ['10.255.255.255', 'private'],
    ['172.15.255.255', 'public'],
    ['172.16.0.0', 'private'],
    ['172.31.255.255', 'private'],
    ['172.32.0.0', 'public'],
    ['192.168.0.1', 'private'],
    ['192.169.0.1', 'public'],
    ['8.8.8.8', 'public'],
    ['100.64.0.1', 'special'],
    ['127.0.0.1', 'special'],
    ['169.254.1.1', 'special'],
    ['224.0.0.251', 'special'],
    ['240.0.0.1', 'special'],
    ['0.0.0.0', 'special'],
  ])('%s -> %s', (text, kind) => expect(classifyScope(ip(text)).kind).toBe(kind));

  it('cite la RFC 1918 pour les plages privées', () => {
    expect(classifyScope(ip('172.16.5.4')).reference).toBe('RFC 1918');
  });

  it.each([
    ['1.0.0.0', 'A'], ['127.255.255.255', 'A'], ['128.0.0.0', 'B'], ['191.255.0.0', 'B'],
    ['192.0.0.0', 'C'], ['223.0.0.0', 'C'], ['224.0.0.0', 'D'], ['239.0.0.0', 'D'], ['240.0.0.0', 'E'],
  ])('classe de %s = %s', (text, expected) => expect(classOf(ip(text))).toBe(expected));
});

describe('représentation binaire', () => {
  it('formate 32 bits groupés par octet', () => {
    expect(toBinary(ip('192.168.1.10'))).toBe('11000000.10101000.00000001.00001010');
    expect(toBinary(IPV4_MAX)).toBe('11111111.11111111.11111111.11111111');
    expect(toBinary(0)).toBe('00000000.00000000.00000000.00000000');
  });

  it.each([
    [24, '11000000.10101000.00000001.', '00001010'],
    [20, '11000000.10101000.0000', '0001.00001010'],
    [0, '', '11000000.10101000.00000001.00001010'],
    [32, '11000000.10101000.00000001.00001010', ''],
  ])('splitBinary /%d', (prefix, network, host) => {
    expect(splitBinary(ip('192.168.1.10'), prefix)).toEqual({ network, host });
  });
});
