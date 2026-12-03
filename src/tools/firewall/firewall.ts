/**
 * Générateur de règles ufw et nftables.
 *
 * MODÈLE DE MENACE : la sortie est conçue pour être collée dans un shell
 * avec les droits root. Toute valeur interpolée est donc soit construite à
 * partir de données déjà validées et normalisées (ports entiers, adresses
 * re-formatées), soit restreinte à une liste blanche de caractères
 * (commentaire). Une saisie hors liste blanche est REFUSÉE, jamais
 * "nettoyée" silencieusement : l'utilisateur doit savoir ce qui sera exécuté.
 */
import { err, ok, quote, type Result } from '../../lib/result';
import { computeSubnet, formatIPv4, parseNetwork } from '../cidr/cidr';

export type FirewallAction = 'allow' | 'deny' | 'reject';
export type FirewallProtocol = 'tcp' | 'udp' | 'tcp-udp' | 'any';

export const ACTIONS: readonly FirewallAction[] = ['allow', 'deny', 'reject'];
export const PROTOCOLS: readonly FirewallProtocol[] = ['tcp', 'udp', 'tcp-udp', 'any'];

export interface FirewallInput {
  readonly action: FirewallAction;
  readonly protocol: FirewallProtocol;
  /** "22", "80,443", "8000-8100" ou "8000:8100" ; vide = tous les ports. */
  readonly ports: string;
  /** Adresse IPv4 ou réseau CIDR ; vide = toute source. */
  readonly source: string;
  readonly comment: string;
}

export interface PortRange {
  readonly from: number;
  readonly to: number;
}

export interface FirewallOutput {
  readonly ufw: readonly string[];
  /** Corps de règle, à placer dans `chain input { ... }` d'un fichier nftables. */
  readonly nftRules: readonly string[];
  /** Commandes ponctuelles équivalentes (ajout à chaud). */
  readonly nftCommands: readonly string[];
  readonly warnings: readonly string[];
}

/** ufw : 15 ports maximum par règle multiport, une plage comptant pour 2. */
export const UFW_MAX_PORT_SLOTS = 15;
export const COMMENT_MAX_LENGTH = 64;

/* ------------------------------------------------------------------ */
/* Validation des entrées                                              */
/* ------------------------------------------------------------------ */

const PORT_PATTERN = /^(?:[1-9][0-9]{0,4})$/;

function parsePort(text: string): Result<number> {
  if (!PORT_PATTERN.test(text)) return err(`Port invalide ${quote(text)} : entier de 1 à 65535 attendu`);
  const port = Number(text);
  return port > 65535 ? err(`Port ${port} hors plage : 1 à 65535`) : ok(port);
}

export function parsePorts(input: string): Result<readonly PortRange[]> {
  const text = input.trim();
  if (text === '') return ok([]);
  const ranges: PortRange[] = [];
  for (const raw of text.split(',')) {
    const item = raw.trim();
    if (item === '') return err('Liste de ports invalide : élément vide entre deux virgules');
    const bounds = item.split(/\s*[-:]\s*/);
    if (bounds.length > 2) return err(`Plage de ports invalide ${quote(item)}`);
    const from = parsePort(bounds[0] ?? '');
    if (!from.ok) return from;
    const to = bounds.length === 2 ? parsePort(bounds[1] ?? '') : from;
    if (!to.ok) return to;
    if (from.value > to.value) return err(`Plage inversée ${quote(item)} : ${from.value} > ${to.value}`);
    ranges.push({ from: from.value, to: to.value });
  }
  // nftables refuse les intervalles qui se chevauchent dans un ensemble anonyme.
  const sorted = [...ranges].sort((a, b) => a.from - b.from);
  for (let i = 1; i < sorted.length; i += 1) {
    const previous = sorted[i - 1]!;
    const current = sorted[i]!;
    if (current.from <= previous.to) {
      return err(`Ports en double ou plages qui se chevauchent : ${formatRange(previous, '-')} et ${formatRange(current, '-')}`);
    }
  }
  return ok(sorted);
}

/**
 * Liste blanche du commentaire : lettres (accents compris), chiffres, espace
 * et `_ . , : ( ) # + @ / -`. Exclus notamment : ' " ` $ \ ; & | < > { } !
 * et les retours à la ligne, qui permettraient de sortir des guillemets ou
 * d'enchaîner une commande shell.
 */
const COMMENT_PATTERN = /^[\p{L}\p{N} _.,:()#+@/-]*$/u;

export function validateComment(input: string): Result<string> {
  const text = input.trim();
  if (text.length > COMMENT_MAX_LENGTH) {
    return err(`Commentaire trop long : ${text.length} caractères, ${COMMENT_MAX_LENGTH} maximum`);
  }
  if (!COMMENT_PATTERN.test(text)) {
    return err('Commentaire refusé : caractère interdit. Autorisés : lettres, chiffres, espace et _ . , : ( ) # + @ / -');
  }
  return ok(text);
}

interface NormalizedSource {
  readonly cidr: string;
  readonly warning: string | null;
}

function normalizeSource(input: string): Result<NormalizedSource | null> {
  const text = input.trim();
  if (text === '' || text.toLowerCase() === 'any') return ok(null);
  const parsed = parseNetwork(text);
  if (!parsed.ok) return err(`Source invalide : ${parsed.error}`);
  const { address, prefix } = parsed.value;
  const subnet = computeSubnet(address, prefix);
  // Re-formatage depuis l'entier : la chaîne interpolée ne provient jamais de la saisie brute.
  const cidr = prefix === 32 ? formatIPv4(subnet.network) : `${formatIPv4(subnet.network)}/${prefix}`;
  if (prefix === 0) {
    return ok({ cidr, warning: 'Source 0.0.0.0/0 : équivaut à « toute source ».' });
  }
  const warning = subnet.hostBitsSet
    ? `Source ${formatIPv4(address)}/${prefix} normalisée en ${cidr} (bits hôte remis à zéro).`
    : null;
  return ok({ cidr, warning });
}

/* ------------------------------------------------------------------ */
/* Avertissements métier                                               */
/* ------------------------------------------------------------------ */

/** Services qu'il ne faut pas exposer à tout Internet sans réflexion. */
export const SENSITIVE_PORTS: ReadonlyMap<number, string> = new Map([
  [21, 'FTP'], [22, 'SSH'], [23, 'Telnet'], [445, 'SMB'], [1433, 'MSSQL'], [2375, 'API Docker non chiffrée'],
  [3306, 'MySQL/MariaDB'], [3389, 'RDP'], [5432, 'PostgreSQL'], [5900, 'VNC'], [6379, 'Redis'],
  [9200, 'Elasticsearch'], [11211, 'Memcached'], [27017, 'MongoDB'],
]);

function sensitiveServices(ports: readonly PortRange[]): string[] {
  const found: string[] = [];
  for (const [port, name] of SENSITIVE_PORTS) {
    if (ports.some((r) => port >= r.from && port <= r.to)) found.push(`${name} (${port})`);
  }
  return found;
}

/* ------------------------------------------------------------------ */
/* Génération                                                          */
/* ------------------------------------------------------------------ */

function formatRange(range: PortRange, separator: ':' | '-'): string {
  return range.from === range.to ? String(range.from) : `${range.from}${separator}${range.to}`;
}

function ufwSlots(ports: readonly PortRange[]): number {
  return ports.reduce((total, r) => total + (r.from === r.to ? 1 : 2), 0);
}

const NFT_VERDICT: Record<FirewallAction, string> = { allow: 'accept', deny: 'drop', reject: 'reject' };

function nftMatch(protocol: FirewallProtocol, ports: readonly PortRange[]): string {
  const portExpr = ports.length === 1
    ? formatRange(ports[0]!, '-')
    : `{ ${ports.map((r) => formatRange(r, '-')).join(', ')} }`;
  if (ports.length === 0) {
    if (protocol === 'any') return '';
    return protocol === 'tcp-udp' ? 'meta l4proto { tcp, udp }' : `meta l4proto ${protocol}`;
  }
  // `th` (transport header) couvre TCP et UDP dans une seule règle.
  return protocol === 'tcp-udp' ? `meta l4proto { tcp, udp } th dport ${portExpr}` : `${protocol} dport ${portExpr}`;
}

function ufwCommand(
  action: FirewallAction,
  proto: 'tcp' | 'udp' | null,
  source: string | null,
  ports: readonly PortRange[],
  comment: string,
): string {
  const parts = ['sudo', 'ufw', action, 'in'];
  if (proto) parts.push('proto', proto);
  parts.push('from', source ?? 'any', 'to', 'any');
  if (ports.length > 0) parts.push('port', ports.map((r) => formatRange(r, ':')).join(','));
  if (comment !== '') parts.push(`comment '${comment}'`);
  return parts.join(' ');
}

export function generateRules(input: FirewallInput): Result<FirewallOutput> {
  const errors: string[] = [];
  const ports = parsePorts(input.ports);
  if (!ports.ok) errors.push(ports.error);
  const source = normalizeSource(input.source);
  if (!source.ok) errors.push(source.error);
  const comment = validateComment(input.comment);
  if (!comment.ok) errors.push(comment.error);
  if (!ACTIONS.includes(input.action)) errors.push('Action inconnue');
  if (!PROTOCOLS.includes(input.protocol)) errors.push('Protocole inconnu');
  if (!ports.ok || !source.ok || !comment.ok || errors.length > 0) return err(errors.join('\n'));

  const portList = ports.value;
  const src = source.value;
  const { action, protocol } = input;

  if (portList.length === 0 && src === null) {
    return err('Règle trop large : précisez au moins un port ou une source. Pour la politique globale, utilisez « ufw default ».');
  }
  if (portList.length > 0 && protocol === 'any') {
    return err('Un filtrage par port implique TCP et/ou UDP : choisissez tcp, udp ou tcp + udp.');
  }
  const multiPort = portList.length > 1 || portList.some((r) => r.from !== r.to);
  if (multiPort && ufwSlots(portList) > UFW_MAX_PORT_SLOTS) {
    return err(`ufw accepte ${UFW_MAX_PORT_SLOTS} ports au plus par règle (une plage compte pour 2) : scindez la règle.`);
  }

  // ufw : une liste ou une plage de ports exige un protocole explicite.
  // Pour tcp + udp, une règle sur un port unique peut omettre "proto" ;
  // sinon il faut deux règles. Sans port, tcp + udp donne aussi deux règles
  // (sans "proto", ufw filtrerait TOUS les protocoles, ICMP compris).
  let ufwProtos: ReadonlyArray<'tcp' | 'udp' | null>;
  if (protocol === 'tcp' || protocol === 'udp') ufwProtos = [protocol];
  else if (protocol === 'any') ufwProtos = [null];
  else ufwProtos = !multiPort && portList.length === 1 ? [null] : ['tcp', 'udp'];

  const ufw = ufwProtos.map((p) => ufwCommand(action, p, src?.cidr ?? null, portList, comment.value));

  const nftBody = [
    src ? `ip saddr ${src.cidr}` : '',
    nftMatch(protocol, portList),
    NFT_VERDICT[action],
    comment.value !== '' ? `comment "${comment.value}"` : '',
  ].filter((part) => part !== '').join(' ');

  const warnings: string[] = [];
  if (src?.warning) warnings.push(src.warning);
  const exposed = sensitiveServices(portList);
  if (action === 'allow' && src === null && exposed.length > 0) {
    warnings.push(`Service sensible exposé à toute source : ${exposed.join(', ')}. Restreignez la source (réseau d'administration, VPN) si possible.`);
  }
  if (action !== 'allow' && src === null && portList.some((r) => 22 >= r.from && 22 <= r.to)) {
    warnings.push('Cette règle bloque SSH pour toutes les sources : risque de perte de l\'accès distant à la machine.');
  }
  if (src !== null && action !== 'allow') {
    warnings.push('ufw applique la première règle correspondante : pour qu\'un blocage prime sur une autorisation existante, utilisez « sudo ufw insert 1 … » à la place.');
  }

  return ok({
    ufw,
    nftRules: [nftBody],
    nftCommands: [`sudo nft 'add rule inet filter input ${nftBody}'`],
    warnings,
  });
}

/* ------------------------------------------------------------------ */
/* Socles recommandés                                                  */
/* ------------------------------------------------------------------ */

export const UFW_BASELINE = [
  'sudo ufw default deny incoming',
  'sudo ufw default allow outgoing',
  'sudo ufw limit in proto tcp from any to any port 22 comment \'SSH (anti brute-force)\'',
  'sudo ufw enable',
  'sudo ufw status verbose',
].join('\n');

export const NFT_BASELINE = `#!/usr/sbin/nft -f
# /etc/nftables.conf : vérifier avec « sudo nft -c -f /etc/nftables.conf » avant d'appliquer.
flush ruleset

table inet filter {
  chain input {
    type filter hook input priority filter; policy drop;

    ct state established,related accept
    ct state invalid drop
    iif "lo" accept

    # ICMPv6 est indispensable au fonctionnement d'IPv6 (découverte de voisins).
    meta l4proto { icmp, ipv6-icmp } accept

    # SSH ouvert AVANT d'activer la politique drop. Restreindre la source si possible :
    # ip saddr 192.168.1.0/24 tcp dport 22 accept comment "SSH admin"
    tcp dport 22 accept comment "SSH"

    # Règles générées ci-dessus : à insérer ici.
  }

  chain forward {
    type filter hook forward priority filter; policy drop;
  }

  chain output {
    type filter hook output priority filter; policy accept;
  }
}`;
