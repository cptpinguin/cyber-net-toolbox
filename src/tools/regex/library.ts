/**
 * Journaux d'exemple et bibliothèque de motifs.
 *
 * Données fictives uniquement : adresses IPv4 de documentation (RFC 5737 :
 * 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), IPv6 de documentation
 * (RFC 3849 : 2001:db8::/32) et domaines réservés (RFC 2606).
 */
import type { RegexFlag } from './regex';

export type SampleId = 'auth' | 'nginx' | 'syslog';

export interface LogSample {
  readonly id: SampleId;
  readonly label: string;
  /** Emplacement habituel du journal (Debian/Ubuntu), cité dans la commande grep. */
  readonly file: string;
  readonly text: string;
}

export const SAMPLES: readonly LogSample[] = [
  {
    id: 'auth',
    label: 'auth.log (SSH, sudo)',
    file: '/var/log/auth.log',
    text: [
      'Dec  3 08:14:02 bastion sshd[2211]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2',
      'Dec  3 08:14:05 bastion sshd[2211]: Failed password for invalid user admin from 203.0.113.45 port 51122 ssh2',
      'Dec  3 08:14:09 bastion sshd[2214]: Invalid user oracle from 203.0.113.45 port 51190',
      'Dec  3 08:15:41 bastion sshd[2230]: Failed password for root from 198.51.100.23 port 40022 ssh2',
      'Dec  3 08:16:10 bastion sshd[2241]: Accepted publickey for alice from 192.0.2.10 port 50544 ssh2: ED25519 SHA256:1x2y3z4w5v6u7t8s9r0q',
      'Dec  3 08:16:10 bastion sshd[2241]: pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)',
      'Dec  3 08:17:33 bastion sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl reload nginx',
      'Dec  3 08:20:02 bastion sshd[2290]: Failed password for alice from 198.51.100.77 port 33410 ssh2',
      'Dec  3 08:20:02 bastion sshd[2290]: Connection closed by authenticating user alice 198.51.100.77 port 33410 [preauth]',
      'Dec  3 08:21:15 bastion sshd[2301]: Accepted password for deploy from 192.0.2.25 port 41822 ssh2',
      'Dec  3 08:22:40 bastion sshd[2310]: Failed password for root from 2001:db8::bad:1 port 60122 ssh2',
      'Dec  3 08:23:02 bastion sshd[2315]: Failed password for invalid user test from 203.0.113.45 port 51388 ssh2',
    ].join('\n'),
  },
  {
    id: 'nginx',
    label: 'Nginx / Apache access.log (format combined)',
    file: '/var/log/nginx/access.log',
    text: [
      '192.0.2.10 - - [03/Dec/2026:08:30:12 +0100] "GET / HTTP/1.1" 200 5120 "-" "Mozilla/5.0 (X11; Linux x86_64)"',
      '203.0.113.45 - - [03/Dec/2026:08:30:15 +0100] "GET /wp-login.php HTTP/1.1" 404 153 "-" "python-requests/2.31"',
      '203.0.113.45 - - [03/Dec/2026:08:30:15 +0100] "GET /.env HTTP/1.1" 404 153 "-" "python-requests/2.31"',
      '198.51.100.23 - - [03/Dec/2026:08:31:02 +0100] "POST /api/login HTTP/1.1" 401 48 "https://www.example.com/login" "Mozilla/5.0"',
      '198.51.100.23 - - [03/Dec/2026:08:31:04 +0100] "POST /api/login HTTP/1.1" 200 312 "https://www.example.com/login" "Mozilla/5.0"',
      '192.0.2.10 - - [03/Dec/2026:08:31:09 +0100] "GET /static/app.css HTTP/2.0" 304 0 "https://www.example.com/" "Mozilla/5.0"',
      '203.0.113.9 - - [03/Dec/2026:08:32:40 +0100] "GET /api/export?id=1%27%20OR%201=1 HTTP/1.1" 500 89 "-" "sqlmap/1.8"',
      '2001:db8::7 - - [03/Dec/2026:08:33:00 +0100] "GET /health HTTP/1.1" 200 2 "-" "kube-probe/1.31"',
      '198.51.100.23 - - [03/Dec/2026:08:34:12 +0100] "GET /admin HTTP/1.1" 403 162 "-" "Mozilla/5.0"',
      '192.0.2.44 - - [03/Dec/2026:08:35:57 +0100] "GET /api/report HTTP/1.1" 502 157 "-" "curl/8.5.0"',
    ].join('\n'),
  },
  {
    id: 'syslog',
    label: 'syslog (noyau, systemd, pare-feu)',
    file: '/var/log/syslog',
    text: [
      'Dec  3 09:00:01 srv-web CRON[3101]: (root) CMD (/usr/local/bin/backup.sh)',
      'Dec  3 09:02:17 srv-web kernel: [UFW BLOCK] IN=eth0 OUT= MAC=52:54:00:12:34:56:52:54:00:ab:cd:ef:08:00 SRC=203.0.113.45 DST=192.0.2.80 LEN=60 TTL=51 PROTO=TCP SPT=51544 DPT=3306',
      'Dec  3 09:02:19 srv-web kernel: [UFW BLOCK] IN=eth0 OUT= MAC=52:54:00:12:34:56:52:54:00:ab:cd:ef:08:00 SRC=203.0.113.45 DST=192.0.2.80 LEN=60 TTL=51 PROTO=TCP SPT=51560 DPT=5432',
      'Dec  3 09:03:44 srv-web systemd[1]: nginx.service: Main process exited, code=exited, status=1/FAILURE',
      'Dec  3 09:03:44 srv-web systemd[1]: nginx.service: Failed with result \'exit-code\'.',
      'Dec  3 09:05:10 srv-web kernel: EXT4-fs warning (device dm-0): ext4_dx_add_entry: Directory index full!',
      'Dec  3 09:06:00 srv-web dhclient[812]: DHCPACK of 192.0.2.80 from 192.0.2.1',
      'Dec  3 09:07:30 srv-web kernel: e1000e 0000:00:1f.6 eth0: NIC Link is Up 1000 Mbps Full Duplex',
      'Dec  3 09:08:12 srv-web NetworkManager[700]: <info>  device (wlan0): set MAC address to 3c:22:fb:01:02:03',
      '2026-12-03T09:10:45.123+01:00 srv-web app[4410]: level=error msg="connexion refusée" upstream=198.51.100.5:8080',
    ].join('\n'),
  },
];

export interface LibraryPattern {
  readonly id: string;
  readonly label: string;
  /** Expression JavaScript, utilisée dans le testeur. */
  readonly pattern: string;
  readonly flags: readonly RegexFlag[];
  /** Équivalent POSIX étendu, écrit à la main pour grep -E (sans \d, (?: ni assertions). */
  readonly ere: string;
  readonly sample: SampleId;
  readonly note: string;
}

const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const OCTET_ERE = '(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])';
const HEX = '[0-9A-Fa-f]{1,4}';

export const LIBRARY: readonly LibraryPattern[] = [
  {
    id: 'ssh-failed',
    label: 'Échecs de connexion SSH (utilisateur, IP, port)',
    pattern: 'Failed password for (?:invalid user )?(\\S+) from (\\S+) port (\\d+)',
    flags: ['g'],
    ere: 'Failed password for (invalid user )?[^[:space:]]+ from [^[:space:]]+ port [0-9]+',
    sample: 'auth',
    note: 'Groupe 1 : compte visé ; groupe 2 : adresse source. « invalid user » signale un compte inexistant, typique d\'une attaque par dictionnaire.',
  },
  {
    id: 'ssh-invalid',
    label: 'Comptes SSH inexistants tentés',
    pattern: 'Invalid user (\\S+) from (\\S+)',
    flags: ['g'],
    ere: 'Invalid user [^[:space:]]+ from [^[:space:]]+',
    sample: 'auth',
    note: 'Liste les noms essayés par un robot : admin, oracle, test… Aucun ne devrait réussir.',
  },
  {
    id: 'ssh-accepted',
    label: 'Connexions SSH réussies (méthode, compte, IP)',
    pattern: 'Accepted (publickey|password) for (\\S+) from (\\S+)',
    flags: ['g'],
    ere: 'Accepted (publickey|password) for [^[:space:]]+ from [^[:space:]]+',
    sample: 'auth',
    note: 'Une connexion « password » alors que PasswordAuthentication devrait être désactivé mérite une enquête.',
  },
  {
    id: 'sudo',
    label: 'Commandes lancées avec sudo',
    pattern: 'sudo:\\s+(\\S+) : .*?COMMAND=(.+)$',
    flags: ['g', 'm'],
    ere: 'sudo:[[:space:]]+[^[:space:]]+ : .*COMMAND=.+$',
    sample: 'auth',
    note: 'Groupe 1 : utilisateur ; groupe 2 : commande exécutée en root. Le drapeau m fait correspondre $ à chaque fin de ligne.',
  },
  {
    id: 'ipv4',
    label: 'Adresse IPv4 (0 à 255 par octet)',
    pattern: `\\b(?:${OCTET}\\.){3}${OCTET}\\b`,
    flags: ['g'],
    ere: `\\b(${OCTET_ERE}\\.){3}${OCTET_ERE}\\b`,
    sample: 'auth',
    note: 'Version stricte : refuse 256 ou 999. La version rapide [0-9]{1,3}(\\.[0-9]{1,3}){3} accepte des valeurs impossibles.',
  },
  {
    id: 'ipv6',
    label: 'Adresse IPv6 (formes complète et compressée)',
    pattern: `(?:${HEX}:){7}${HEX}|(?:${HEX}:){1,7}(?::${HEX}){1,7}|(?:${HEX}:){1,7}:|::(?:${HEX}:){0,6}${HEX}`,
    flags: ['g'],
    ere: '([0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|([0-9A-Fa-f]{1,4}:){1,7}(:[0-9A-Fa-f]{1,4}){1,7}|([0-9A-Fa-f]{1,4}:){1,7}:|::([0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4}',
    sample: 'nginx',
    note: 'Détection pratique, pas une validation complète (formes mixtes avec IPv4 non couvertes). Ne confond pas une heure 08:30:12 avec une adresse.',
  },
  {
    id: 'mac',
    label: 'Adresse MAC (séparateur : ou -)',
    pattern: '\\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\\b',
    flags: ['g'],
    ere: '\\b[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}\\b',
    sample: 'syslog',
    note: 'Le champ MAC= des journaux de pare-feu concatène MAC destination, MAC source et type : le motif en extrait les morceaux.',
  },
  {
    id: 'http-status',
    label: 'Code HTTP d\'une ligne d\'accès (groupe nommé)',
    pattern: '" (?<status>[1-5]\\d{2}) (?<bytes>\\d+|-)',
    flags: ['g'],
    ere: '" [1-5][0-9]{2} ([0-9]+|-)',
    sample: 'nginx',
    note: 'Groupes nommés status et bytes. Le guillemet qui précède évite de confondre le code avec un autre nombre de la ligne.',
  },
  {
    id: 'http-errors',
    label: 'Erreurs HTTP 4xx et 5xx',
    pattern: '^(\\S+) .*" ([45]\\d{2}) ',
    flags: ['g', 'm'],
    ere: '^[^[:space:]]+ .*" [45][0-9]{2} ',
    sample: 'nginx',
    note: 'Groupe 1 : client ; groupe 2 : code. 401/403 : refus d\'accès ; 404 en rafale : balayage de chemins ; 5xx : panne côté serveur.',
  },
  {
    id: 'iso-time',
    label: 'Horodatage ISO 8601',
    pattern: '\\d{4}-\\d{2}-\\d{2}[T ]\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:?\\d{2})?',
    flags: ['g'],
    ere: '[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?(Z|[+-][0-9]{2}:?[0-9]{2})?',
    sample: 'syslog',
    note: 'Format des journaux applicatifs et de journalctl -o short-iso. Le fuseau (Z = UTC, +01:00) est facultatif.',
  },
  {
    id: 'syslog-time',
    label: 'Horodatage syslog (Dec  3 08:14:02)',
    pattern: '^[A-Z][a-z]{2} [ \\d]\\d \\d{2}:\\d{2}:\\d{2}',
    flags: ['g', 'm'],
    ere: '^[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2}',
    sample: 'auth',
    note: 'Le jour sur un chiffre est précédé d\'une espace (« Dec  3 ») : d\'où [ \\d]. Ce format n\'indique ni l\'année ni le fuseau.',
  },
  {
    id: 'ufw-block',
    label: 'Paquets bloqués par ufw (source, port visé)',
    pattern: '\\[UFW BLOCK\\].*?SRC=(\\S+).*?DPT=(\\d+)',
    flags: ['g'],
    ere: '\\[UFW BLOCK\\].*SRC=[^[:space:]]+.*DPT=[0-9]+',
    sample: 'syslog',
    note: 'Groupe 1 : adresse source ; groupe 2 : port de destination. Des DPT variés depuis une même source trahissent un balayage de ports.',
  },
];
