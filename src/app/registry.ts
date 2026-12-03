import { mountChmod } from '../tools/chmod/view';
import { mountCidr } from '../tools/cidr/view';
import { mountDiff } from '../tools/diff/view';
import { mountDocs } from '../tools/docs/view';
import { mountEncoding } from '../tools/encoding/view';
import { mountFirewall } from '../tools/firewall/view';
import { mountHeaders } from '../tools/headers/view';
import { mountJwt } from '../tools/jwt/view';
import { mountLvm } from '../tools/lvm/view';
import { mountRegex } from '../tools/regex/view';
import { mountSecrets } from '../tools/secrets/view';
import { mountSsh } from '../tools/ssh/view';
import type { ToolCategory, ToolDefinition } from './types';

/** Catégories de la barre latérale, dans l'ordre d'affichage. */
export const CATEGORIES: readonly { readonly id: ToolCategory; readonly label: string }[] = [
  { id: 'network', label: 'Réseau' },
  { id: 'system', label: 'Système & Linux' },
  { id: 'security', label: 'Sécurité & Crypto' },
  { id: 'docs', label: 'Documentation' },
];

/**
 * Registre déclaratif des outils, groupés par catégorie. L'ordre définit la
 * navigation et les raccourcis clavier : la n-ième entrée correspond à la
 * n-ième touche de la rangée du haut (1…9, 0, -, =). La documentation reste
 * en dernier.
 */
export const TOOLS: readonly ToolDefinition[] = [
  {
    id: 'cidr',
    category: 'network',
    abbr: 'IP',
    title: 'Calculateur de sous-réseaux IPv4 / CIDR',
    navLabel: 'Sous-réseaux CIDR',
    summary: 'Adresse réseau, broadcast, plage d\'hôtes, wildcard et représentation binaire.',
    mount: mountCidr,
  },
  {
    id: 'firewall',
    category: 'network',
    abbr: 'FW',
    title: 'Générateur de règles pare-feu Linux',
    navLabel: 'Pare-feu ufw / nftables',
    summary: 'Commandes ufw et syntaxe nftables équivalentes, prêtes à copier.',
    mount: mountFirewall,
  },
  {
    id: 'headers',
    category: 'network',
    abbr: 'HT',
    title: 'En-têtes HTTP de sécurité',
    navLabel: 'En-têtes HTTP',
    summary: 'Analyse d\'en-têtes bruts (curl -sI) et génération pour Vercel et Nginx.',
    mount: mountHeaders,
  },
  {
    id: 'chmod',
    category: 'system',
    abbr: 'CH',
    title: 'Permissions Linux : chmod et umask',
    navLabel: 'Permissions chmod',
    summary: 'Droits rwx, bits SUID/SGID/sticky, notations octale et symbolique, effet d\'un umask.',
    mount: mountChmod,
  },
  {
    id: 'lvm',
    category: 'system',
    abbr: 'LV',
    title: 'Assistant de stockage LVM',
    navLabel: 'Stockage LVM',
    summary: 'Créer, étendre ou réduire un volume logique : commandes ordonnées et contrôles.',
    mount: mountLvm,
  },
  {
    id: 'regex',
    category: 'system',
    abbr: 'RX',
    title: 'Testeur d\'expressions régulières pour les journaux',
    navLabel: 'Regex / Logs',
    summary: 'Surlignage des correspondances, groupes capturés, motifs prêts à l\'emploi et équivalent grep -E.',
    mount: mountRegex,
  },
  {
    id: 'diff',
    category: 'system',
    abbr: 'DF',
    title: 'Comparateur de fichiers et de configurations',
    navLabel: 'Comparateur diff',
    summary: 'Différences ligne par ligne (algorithme LCS), compteurs et sortie au format diff -u.',
    mount: mountDiff,
  },
  {
    id: 'jwt',
    category: 'security',
    abbr: 'JW',
    title: 'Décodeur et inspecteur JWT',
    navLabel: 'Inspecteur JWT',
    summary: 'Décodage Base64URL du header et du payload, contrôle des dates et de l\'algorithme.',
    mount: mountJwt,
  },
  {
    id: 'encoding',
    category: 'security',
    abbr: 'EN',
    title: 'Encodage et empreintes cryptographiques',
    navLabel: 'Encodage / Hachage',
    summary: 'Base64, Base64URL, URL, hexadécimal et SHA-256/384/512 via Web Crypto.',
    mount: mountEncoding,
  },
  {
    id: 'ssh',
    category: 'security',
    abbr: 'SH',
    title: 'Clés SSH et durcissement du serveur sshd',
    navLabel: 'SSH / sshd',
    summary: 'Commandes ssh-keygen et ssh-copy-id, permissions strictes et fichier sshd_config.d durci.',
    mount: mountSsh,
  },
  {
    id: 'secrets',
    category: 'security',
    abbr: 'SE',
    title: 'Générateur de secrets et analyseur d\'entropie',
    navLabel: 'Secrets / Entropie',
    summary: 'Mots de passe, phrases de passe, clés et UUID tirés par crypto.getRandomValues, entropie en bits.',
    mount: mountSecrets,
  },
  {
    id: 'docs',
    category: 'docs',
    abbr: 'DO',
    title: 'Documentation et glossaire',
    navLabel: 'Documentation',
    summary: 'Prise en main, fondamentaux, mode d\'emploi de chaque outil, exemples terrain et glossaire de A à Z.',
    mount: mountDocs,
  },
];

export const DEFAULT_TOOL = TOOLS[0]!;
