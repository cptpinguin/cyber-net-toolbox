/**
 * Calculs IPv4 / CIDR (RFC 4632).
 *
 * Les opérateurs bit à bit JavaScript travaillent sur des entiers SIGNÉS
 * 32 bits : 192.168.0.0 & 0xffffff00 donne un nombre négatif. Chaque
 * opération bit à bit se termine donc par `>>> 0`, qui réinterprète le
 * résultat comme un entier NON signé dans [0, 2^32 - 1].
 */
import { err, ok, quote, type Result } from '../../lib/result';

export const IPV4_MAX = 0xffffffff;

export interface AddressWithPrefix {
  readonly address: number;
  readonly prefix: number;
}

export type ScopeKind = 'private' | 'public' | 'special';

export interface AddressScope {
  readonly kind: ScopeKind;
  readonly label: string;
  readonly reference: string | null;
}

export interface SubnetInfo {
  readonly address: number;
  readonly prefix: number;
  readonly mask: number;
  readonly wildcard: number;
  readonly network: number;
  /** null pour /31 et /32 : pas d'adresse de broadcast (RFC 3021). */
  readonly broadcast: number | null;
  readonly firstHost: number;
  readonly lastHost: number;
  readonly totalAddresses: number;
  readonly usableHosts: number;
  /** Vrai si l'adresse saisie n'est pas l'adresse réseau (bits hôte à 1). */
  readonly hostBitsSet: boolean;
  readonly ipClass: 'A' | 'B' | 'C' | 'D' | 'E';
  readonly scope: AddressScope;
}

/* ------------------------------------------------------------------ */
/* Conversion texte <-> entier                                         */
/* ------------------------------------------------------------------ */

export function parseIPv4(input: string): Result<number> {
  const text = input.trim();
  if (text.includes(':')) return err(`IPv6 non pris en charge : ${quote(text)}`);
  const parts = text.split('.');
  if (parts.length !== 4) {
    return err(`Adresse IPv4 invalide ${quote(text)} : quatre octets séparés par des points attendus`);
  }
  let value = 0;
  for (const [index, part] of parts.entries()) {
    // Zéros non significatifs refusés : "010" vaut 8 (octal) pour inet_aton, 10 ailleurs.
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) {
      return err(`Octet n°${index + 1} invalide ${quote(part)} : entier décimal sans zéro non significatif attendu`);
    }
    const octet = Number(part);
    if (octet > 255) return err(`Octet n°${index + 1} hors plage : ${octet} > 255`);
    value = ((value << 8) | octet) >>> 0;
  }
  return ok(value);
}

export function formatIPv4(value: number): string {
  const v = value >>> 0;
  return [v >>> 24, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff].join('.');
}

/* ------------------------------------------------------------------ */
/* Masques                                                             */
/* ------------------------------------------------------------------ */

export function prefixToMask(prefix: number): number {
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new RangeError(`Préfixe hors plage : ${prefix}`);
  }
  // Piège : en JavaScript, x << 32 vaut x << 0 (le décalage est pris modulo 32).
  // Sans ce cas particulier, /0 produirait 255.255.255.255 au lieu de 0.0.0.0.
  return prefix === 0 ? 0 : (IPV4_MAX << (32 - prefix)) >>> 0;
}

/** Renvoie la longueur de préfixe d'un masque, ou null s'il n'est pas contigu. */
export function maskToPrefix(mask: number): number | null {
  const inverted = ~mask >>> 0;
  // Masque valide <=> les bits hôte (inversés) forment un bloc de 1 à droite
  // <=> inverted + 1 est une puissance de 2 <=> (inverted + 1) & inverted === 0.
  if (((inverted + 1) & inverted) !== 0) return null;
  return Math.clz32(inverted);
}

export function parsePrefixOrMask(input: string): Result<number> {
  const text = input.trim().replace(/^\//, '');
  if (/^[0-9]+$/.test(text)) {
    if (!/^(0|[1-9][0-9]?)$/.test(text)) return err(`Préfixe invalide ${quote(text)}`);
    const prefix = Number(text);
    if (prefix > 32) return err(`Préfixe /${prefix} hors plage : 0 à 32 attendu`);
    return ok(prefix);
  }
  if (text.includes('.')) {
    const mask = parseIPv4(text);
    if (!mask.ok) return err(`Masque invalide : ${mask.error}`);
    const prefix = maskToPrefix(mask.value);
    if (prefix === null) {
      const inverted = ~mask.value >>> 0;
      const hint = maskToPrefix(inverted) !== null
        ? ` Il s'agit probablement d'un masque inverse (wildcard) ; le masque correspondant est ${formatIPv4(inverted)}.`
        : '';
      return err(`Masque non contigu ${quote(text)} : les bits à 1 doivent être consécutifs depuis la gauche.${hint}`);
    }
    return ok(prefix);
  }
  return err(`Préfixe ou masque invalide ${quote(text)}`);
}

/**
 * Accepte "192.168.1.10/24", "192.168.1.10 / 24",
 * "192.168.1.10 255.255.255.0" et "192.168.1.10/255.255.255.0".
 */
export function parseCidrInput(input: string): Result<AddressWithPrefix> {
  const text = input.trim();
  if (text === '') {
    return err('Saisissez une adresse suivie d\'un préfixe (192.168.1.10/24) ou d\'un masque (192.168.1.10 255.255.255.0).');
  }
  const match = /^([^\s/]+)\s*(?:\/|\s)\s*([^\s/]+)$/.exec(text);
  if (!match) {
    const alone = parseIPv4(text);
    return alone.ok
      ? err('Préfixe manquant : ajoutez /24 ou un masque comme 255.255.255.0.')
      : err(alone.error);
  }
  const address = parseIPv4(match[1] ?? '');
  if (!address.ok) return err(address.error);
  const prefix = parsePrefixOrMask(match[2] ?? '');
  if (!prefix.ok) return err(prefix.error);
  return ok({ address: address.value, prefix: prefix.value });
}

/** Adresse seule (=> /32) ou notation CIDR. Utilisé pour les sources de pare-feu. */
export function parseNetwork(input: string): Result<AddressWithPrefix> {
  const text = input.trim();
  if (/[\s/]/.test(text)) return parseCidrInput(text);
  const address = parseIPv4(text);
  return address.ok ? ok({ address: address.value, prefix: 32 }) : err(address.error);
}

/* ------------------------------------------------------------------ */
/* Classification                                                      */
/* ------------------------------------------------------------------ */

interface ScopeRange {
  readonly network: number;
  readonly prefix: number;
  readonly scope: AddressScope;
}

const range = (cidr: string, kind: ScopeKind, label: string, reference: string): ScopeRange => {
  const parsed = parseCidrInput(cidr);
  if (!parsed.ok) throw new Error(`Table de portées invalide : ${cidr}`);
  return { network: parsed.value.address, prefix: parsed.value.prefix, scope: { kind, label, reference } };
};

/** Ordonnée du plus spécifique au plus large quand des plages se recouvrent. */
const SCOPE_TABLE: readonly ScopeRange[] = [
  range('0.0.0.0/8', 'special', '« Ce réseau » (non routable)', 'RFC 1122'),
  range('10.0.0.0/8', 'private', 'Privée', 'RFC 1918'),
  range('100.64.0.0/10', 'special', 'Espace partagé CGNAT', 'RFC 6598'),
  range('127.0.0.0/8', 'special', 'Boucle locale (loopback)', 'RFC 1122'),
  range('169.254.0.0/16', 'special', 'Lien local (APIPA)', 'RFC 3927'),
  range('172.16.0.0/12', 'private', 'Privée', 'RFC 1918'),
  range('192.0.0.0/24', 'special', 'Affectations de protocoles IETF', 'RFC 6890'),
  range('192.0.2.0/24', 'special', 'Documentation (TEST-NET-1)', 'RFC 5737'),
  range('192.88.99.0/24', 'special', 'Relais anycast 6to4 (obsolète)', 'RFC 7526'),
  range('192.168.0.0/16', 'private', 'Privée', 'RFC 1918'),
  range('198.18.0.0/15', 'special', 'Tests de performance', 'RFC 2544'),
  range('198.51.100.0/24', 'special', 'Documentation (TEST-NET-2)', 'RFC 5737'),
  range('203.0.113.0/24', 'special', 'Documentation (TEST-NET-3)', 'RFC 5737'),
  range('224.0.0.0/4', 'special', 'Multicast', 'RFC 5771'),
  range('255.255.255.255/32', 'special', 'Broadcast limité', 'RFC 919'),
  range('240.0.0.0/4', 'special', 'Réservée (usage futur)', 'RFC 1112'),
];

const PUBLIC_SCOPE: AddressScope = { kind: 'public', label: 'Publique (routable sur Internet)', reference: null };

export function classifyScope(address: number): AddressScope {
  for (const entry of SCOPE_TABLE) {
    if (((address & prefixToMask(entry.prefix)) >>> 0) === entry.network) return entry.scope;
  }
  return PUBLIC_SCOPE;
}

/** Classe historique (classful, obsolète depuis CIDR mais encore demandée en cours). */
export function classOf(address: number): SubnetInfo['ipClass'] {
  const first = address >>> 24;
  if (first < 128) return 'A';
  if (first < 192) return 'B';
  if (first < 224) return 'C';
  if (first < 240) return 'D';
  return 'E';
}

/* ------------------------------------------------------------------ */
/* Calcul du sous-réseau                                               */
/* ------------------------------------------------------------------ */

export function computeSubnet(address: number, prefix: number): SubnetInfo {
  const mask = prefixToMask(prefix);
  const wildcard = ~mask >>> 0;
  const network = (address & mask) >>> 0;
  const lastAddress = (network | wildcard) >>> 0;
  const totalAddresses = 2 ** (32 - prefix);

  let firstHost: number;
  let lastHost: number;
  let usableHosts: number;
  let broadcast: number | null;
  if (prefix === 32) {
    // Route hôte : une seule adresse.
    firstHost = network;
    lastHost = network;
    usableHosts = 1;
    broadcast = null;
  } else if (prefix === 31) {
    // RFC 3021 : liaison point à point, les deux adresses sont utilisables.
    firstHost = network;
    lastHost = lastAddress;
    usableHosts = 2;
    broadcast = null;
  } else {
    firstHost = (network + 1) >>> 0;
    lastHost = (lastAddress - 1) >>> 0;
    usableHosts = totalAddresses - 2;
    broadcast = lastAddress;
  }

  return {
    address: address >>> 0,
    prefix,
    mask,
    wildcard,
    network,
    broadcast,
    firstHost,
    lastHost,
    totalAddresses,
    usableHosts,
    hostBitsSet: (address >>> 0) !== network,
    ipClass: classOf(address),
    scope: classifyScope(address),
  };
}

/* ------------------------------------------------------------------ */
/* Représentation binaire                                              */
/* ------------------------------------------------------------------ */

export function toBinary(value: number): string {
  const bits = (value >>> 0).toString(2).padStart(32, '0');
  return [bits.slice(0, 8), bits.slice(8, 16), bits.slice(16, 24), bits.slice(24)].join('.');
}

/** Sépare la représentation binaire pointée en partie réseau / partie hôte. */
export function splitBinary(value: number, prefix: number): { readonly network: string; readonly host: string } {
  const dotted = toBinary(value);
  // Position du bit n°prefix dans la chaîne pointée : un point tous les 8 bits.
  const cut = prefix + Math.floor(prefix / 8);
  return { network: dotted.slice(0, cut), host: dotted.slice(cut) };
}
