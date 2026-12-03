/**
 * Clés SSH (ssh-keygen, ssh-copy-id) et durcissement du serveur OpenSSH.
 *
 * Références : ssh-keygen(1), ssh-copy-id(1), sshd_config(5), guide ANSSI
 * « Recommandations pour un usage sécurisé d'(Open)SSH ».
 *
 * Point clé de sshd_config(5) : « pour chaque mot-clé, la PREMIÈRE valeur
 * obtenue est utilisée ». La directive « Include /etc/ssh/sshd_config.d/*.conf »
 * est placée en tête du fichier principal (Debian, Ubuntu, RHEL 9) et les
 * fichiers inclus sont lus par ordre alphabétique : un fichier « 00-… » gagne
 * contre « 50-cloud-init.conf », un fichier « 99-… » perd.
 *
 * Sécurité (invariant 7) : toute valeur interpolée est validée par liste
 * blanche ; une saisie non conforme est refusée, jamais nettoyée.
 * Logique pure, sans DOM.
 */
import type { Finding } from '../../lib/findings';
import { err, ok, quote, type Result } from '../../lib/result';
import { parseIPv4 } from '../cidr/cidr';

export type KeyType = 'ed25519' | 'ecdsa' | 'rsa';
export const KEY_TYPES: readonly KeyType[] = ['ed25519', 'ecdsa', 'rsa'];

export const KDF_MIN = 16;
export const KDF_MAX = 500;
export const KDF_DEFAULT = 100;

/* ------------------------------------------------------------------ */
/* Validation                                                          */
/* ------------------------------------------------------------------ */

/** Nom de compte POSIX portable (useradd : minuscules, chiffres, _ et -, 32 caractères). */
const USER = /^[a-z_][a-z0-9_-]{0,31}$/;

export function validateUser(input: string): Result<string> {
  const user = input.trim();
  if (user === '') return err('Indiquez un nom de compte.');
  if (!USER.test(user)) return err(`Compte refusé ${quote(user)} : minuscules, chiffres, _ et - uniquement, en commençant par une lettre ou _ (32 caractères au plus).`);
  return ok(user);
}

/** Liste de comptes séparés par des espaces ou des virgules (AllowUsers). */
export function parseUserList(input: string): Result<readonly string[]> {
  const items = input.split(/[\s,]+/).filter(Boolean);
  const users: string[] = [];
  for (const item of items) {
    const user = validateUser(item);
    if (!user.ok) return user;
    if (!users.includes(user.value)) users.push(user.value);
  }
  return ok(users);
}

const HOSTNAME = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;

/** Serveur : adresse IPv4 (validée par le calculateur CIDR) ou nom DNS. */
export function validateHost(input: string): Result<string> {
  const host = input.trim();
  if (host === '') return err('Indiquez l\'adresse ou le nom du serveur.');
  if (/^[\d.]+$/.test(host)) {
    const ip = parseIPv4(host);
    return ip.ok ? ok(host) : err(`Adresse IPv4 invalide : ${ip.error}`);
  }
  if (!HOSTNAME.test(host)) return err(`Serveur refusé ${quote(host)} : adresse IPv4 ou nom DNS (lettres, chiffres, tirets et points).`);
  return ok(host);
}

export function validatePort(input: string): Result<number> {
  const text = input.trim();
  if (!/^\d{1,5}$/.test(text)) return err('Le port est un nombre entier entre 1 et 65535.');
  const port = Number(text);
  if (port < 1 || port > 65535) return err('Le port est un nombre entier entre 1 et 65535.');
  return ok(port);
}

/** Commentaire de clé : texte libre restreint, placé entre apostrophes. */
const COMMENT = /^[A-Za-z0-9@._+ -]{0,64}$/;

export function validateComment(input: string): Result<string> {
  const comment = input.trim();
  if (!COMMENT.test(comment)) return err('Commentaire refusé : lettres non accentuées, chiffres, espace et @ . _ + - (64 caractères au plus).');
  return ok(comment);
}

/** Nom du fichier de clé dans ~/.ssh. */
const KEY_FILE = /^[A-Za-z0-9._-]{1,64}$/;

export function validateKeyFile(input: string): Result<string> {
  const name = input.trim();
  if (!KEY_FILE.test(name) || name.startsWith('.') || name.endsWith('.pub')) {
    return err(`Nom de fichier refusé ${quote(name)} : lettres, chiffres, . _ - (sans « .pub », ajouté automatiquement).`);
  }
  return ok(name);
}

/* ------------------------------------------------------------------ */
/* Génération de la paire de clés et installation                       */
/* ------------------------------------------------------------------ */

export interface KeyInput {
  readonly type: KeyType;
  readonly comment: string;
  readonly rounds: number;
  readonly fileName: string;
  readonly user: string;
  readonly host: string;
  readonly port: string;
}

export interface KeyCommands {
  readonly keygen: string;
  readonly copyLinux: string;
  readonly copyWindows: string;
  readonly permissionsClient: string;
  readonly permissionsServer: string;
  readonly test: string;
  readonly warnings: readonly string[];
}

export function defaultKeyFile(type: KeyType): string {
  return `id_${type}`;
}

export function generateKeyCommands(input: KeyInput): Result<KeyCommands> {
  const comment = validateComment(input.comment);
  const file = validateKeyFile(input.fileName);
  const user = validateUser(input.user);
  const host = validateHost(input.host);
  const port = validatePort(input.port);
  const rounds = Number.isInteger(input.rounds) && input.rounds >= KDF_MIN && input.rounds <= KDF_MAX
    ? ok(input.rounds)
    : err(`Le nombre de tours KDF va de ${KDF_MIN} à ${KDF_MAX}.`);
  const errors = [comment, file, user, host, port, rounds].flatMap((r) => (r.ok ? [] : [r.error]));
  if (!comment.ok || !file.ok || !user.ok || !host.ok || !port.ok || !rounds.ok) return err(errors.join('\n'));

  const size = input.type === 'rsa' ? ' -b 4096' : input.type === 'ecdsa' ? ' -b 521' : '';
  const keyPath = `~/.ssh/${file.value}`;
  const commentArg = comment.value === '' ? '' : ` -C '${comment.value}'`;
  const portArg = port.value === 22 ? '' : ` -p ${port.value}`;
  const target = `${user.value}@${host.value}`;
  const warnings: string[] = [];
  if (input.type === 'rsa') warnings.push('RSA 4096 reste sûr mais produit des clés et signatures bien plus lourdes qu\'Ed25519. À réserver aux serveurs anciens (OpenSSH antérieur à 6.5) ou aux équipements qui n\'acceptent pas Ed25519.');
  if (input.type === 'ecdsa') warnings.push('ECDSA repose sur les courbes NIST et sur un aléa parfait à chaque signature. Ed25519 est préférable quand le serveur le permet.');
  if (rounds.value < KDF_DEFAULT) warnings.push(`Moins de ${KDF_DEFAULT} tours KDF : la phrase de passe d'une clé volée se teste plus vite par force brute.`);

  return ok({
    keygen: `ssh-keygen -t ${input.type}${size} -a ${rounds.value}${commentArg} -f ${keyPath}`,
    copyLinux: `ssh-copy-id -i ${keyPath}.pub${portArg} ${target}`,
    copyWindows: `type $env:USERPROFILE\\.ssh\\${file.value}.pub | ssh${portArg} ${target} "umask 077; mkdir -p ~/.ssh; cat >> ~/.ssh/authorized_keys"`,
    permissionsClient: [
      'chmod 700 ~/.ssh',
      `chmod 600 ${keyPath}`,
      `chmod 644 ${keyPath}.pub`,
    ].join('\n'),
    permissionsServer: [
      'chmod 700 ~/.ssh',
      'chmod 600 ~/.ssh/authorized_keys',
      'ls -ld ~ ~/.ssh ~/.ssh/authorized_keys',
    ].join('\n'),
    test: `ssh -i ${keyPath}${portArg} -o PasswordAuthentication=no ${target}`,
    warnings,
  });
}

/* ------------------------------------------------------------------ */
/* Durcissement de sshd                                                */
/* ------------------------------------------------------------------ */

export type DropInName = '00-hardening.conf' | '99-hardening.conf';
export const DROP_IN_NAMES: readonly DropInName[] = ['00-hardening.conf', '99-hardening.conf'];

export interface HardeningInput {
  readonly fileName: DropInName;
  readonly port: string;
  readonly allowUsers: string;
  readonly maxAuthTries: number;
  readonly disableForwarding: boolean;
  /** Compte utilisé pour se connecter (contrôle anti-verrouillage). */
  readonly loginUser: string;
}

export interface HardeningOutput {
  readonly path: string;
  readonly config: string;
  readonly apply: string;
  readonly verify: string;
  readonly findings: readonly Finding[];
}

export const MAX_AUTH_TRIES_RANGE = { min: 1, max: 6 } as const;

export function generateHardening(input: HardeningInput): Result<HardeningOutput> {
  const port = validatePort(input.port);
  const users = parseUserList(input.allowUsers);
  const tries = Number.isInteger(input.maxAuthTries) && input.maxAuthTries >= MAX_AUTH_TRIES_RANGE.min && input.maxAuthTries <= MAX_AUTH_TRIES_RANGE.max
    ? ok(input.maxAuthTries)
    : err(`MaxAuthTries va de ${MAX_AUTH_TRIES_RANGE.min} à ${MAX_AUTH_TRIES_RANGE.max}.`);
  const login = input.loginUser.trim() === '' ? ok('') : validateUser(input.loginUser);
  const errors = [port, users, tries, login].flatMap((r) => (r.ok ? [] : [r.error]));
  if (!port.ok || !users.ok || !tries.ok || !login.ok) return err(errors.join('\n'));
  if (!DROP_IN_NAMES.includes(input.fileName)) return err('Nom de fichier inattendu.');

  const path = `/etc/ssh/sshd_config.d/${input.fileName}`;
  const lines = [
    `# ${path} : généré par Cyber-Net Toolbox. Relire avant d'appliquer.`,
    '# sshd_config(5) : la PREMIÈRE valeur lue pour un mot-clé l\'emporte.',
    '',
    `Port ${port.value}`,
    '',
    '# Authentification : clés uniquement, pas de connexion directe en root',
    'PermitRootLogin no',
    'PubkeyAuthentication yes',
    'PasswordAuthentication no',
    'KbdInteractiveAuthentication no',
    'PermitEmptyPasswords no',
    'AuthenticationMethods publickey',
    `MaxAuthTries ${tries.value}`,
    'LoginGraceTime 30',
    'MaxStartups 10:30:60',
  ];
  if (users.value.length > 0) lines.push('', '# Comptes autorisés (tous les autres sont refusés)', `AllowUsers ${users.value.join(' ')}`);
  lines.push(
    '',
    '# Sessions inactives coupées après 2 × 300 s sans réponse du client',
    'ClientAliveInterval 300',
    'ClientAliveCountMax 2',
    '',
    '# Journalisation : VERBOSE enregistre l\'empreinte de la clé utilisée',
    'LogLevel VERBOSE',
  );
  if (input.disableForwarding) {
    lines.push(
      '',
      '# Pas de redirection (tunnels, agent, X11) : un bastion compromis ne sert pas de rebond',
      'DisableForwarding yes',
      'X11Forwarding no',
      'AllowAgentForwarding no',
      'AllowTcpForwarding no',
      'PermitTunnel no',
    );
  } else {
    lines.push('', 'X11Forwarding no');
  }

  const findings: Finding[] = [];
  if (input.fileName === '99-hardening.conf') {
    findings.push({
      severity: 'danger',
      title: '99-hardening.conf est lu en DERNIER : ses valeurs peuvent être ignorées',
      detail: 'sshd retient la première valeur rencontrée. Sur Ubuntu en cloud, 50-cloud-init.conf contient souvent « PasswordAuthentication yes » et l\'emporte. Préférez 00-hardening.conf, puis contrôlez la configuration effective avec sshd -T.',
    });
  } else {
    findings.push({
      severity: 'ok',
      title: '00-hardening.conf est lu en premier',
      detail: 'Ses valeurs priment sur les autres fichiers de sshd_config.d et sur le fichier principal (Include placé en tête sur Debian, Ubuntu et RHEL 9). Vérifiez-le quand même avec sshd -T.',
    });
  }
  if (users.value.length === 0) {
    findings.push({ severity: 'warning', title: 'AllowUsers vide', detail: 'Tout compte qui possède une clé autorisée peut se connecter. Listez explicitement les comptes d\'administration.' });
  }
  if (login.value !== '' && users.value.length > 0 && !users.value.includes(login.value)) {
    findings.push({
      severity: 'danger',
      title: `Risque de verrouillage : « ${login.value} » n'est pas dans AllowUsers`,
      detail: 'Après rechargement, ce compte sera refusé. Ajoutez-le à la liste ou gardez une console de secours.',
    });
  }
  if (users.value.includes('root')) {
    findings.push({ severity: 'warning', title: 'root figure dans AllowUsers', detail: 'PermitRootLogin no le refusera quand même : connectez-vous avec un compte nominatif, puis sudo.' });
  }
  if (port.value !== 22) {
    findings.push({
      severity: 'warning',
      title: `Changement de port (${port.value}) : trois étapes à ne pas oublier`,
      detail: `Ouvrez ${port.value}/tcp dans le pare-feu AVANT de recharger ; sous RHEL avec SELinux : semanage port -a -t ssh_port_t -p tcp ${port.value} ; sous Ubuntu 22.10 et plus (activation par socket) : systemctl daemon-reload puis systemctl restart ssh.socket. Changer de port réduit le bruit des robots, ce n'est pas une protection.`,
    });
    if (port.value > 1023) {
      findings.push({
        severity: 'info',
        title: 'Port non privilégié (supérieur à 1023)',
        detail: 'Si sshd s\'arrête, n\'importe quel compte local peut ouvrir ce port et imiter le service. Les clients le détecteraient (empreinte d\'hôte différente), à condition de ne pas ignorer l\'alerte.',
      });
    }
  }
  if (tries.value > 3) {
    findings.push({ severity: 'info', title: `MaxAuthTries ${tries.value}`, detail: 'Chaque clé proposée par l\'agent SSH compte comme une tentative ; l\'ANSSI recommande une valeur basse (3 ou moins).' });
  }

  const reload = port.value === 22
    ? 'sudo systemctl reload ssh || sudo systemctl reload sshd'
    : 'sudo systemctl daemon-reload && (sudo systemctl restart ssh.socket 2>/dev/null || sudo systemctl reload ssh || sudo systemctl reload sshd)';
  return ok({
    path,
    config: lines.join('\n'),
    apply: [
      `sudoedit ${path}`,
      'sudo sshd -t',
      reload,
    ].join('\n'),
    verify: [
      'sudo sshd -T | grep -Ei \'^(port|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|maxauthtries|allowusers|loglevel|disableforwarding) \'',
      `ssh${port.value === 22 ? '' : ` -p ${port.value}`} -o PubkeyAuthentication=no -o PreferredAuthentications=password ${login.value === '' ? 'compte' : login.value}@serveur`,
    ].join('\n'),
    findings,
  });
}
