import { mountCidr } from '../tools/cidr/view';
import { mountDocs } from '../tools/docs/view';
import { mountEncoding } from '../tools/encoding/view';
import { mountFirewall } from '../tools/firewall/view';
import { mountHeaders } from '../tools/headers/view';
import { mountJwt } from '../tools/jwt/view';
import type { ToolDefinition } from './types';

/**
 * Registre déclaratif des outils. L'ordre définit la navigation et les
 * raccourcis clavier (touche 1 = premier outil, etc.).
 */
export const TOOLS: readonly ToolDefinition[] = [
  {
    id: 'cidr',
    title: 'Calculateur de sous-réseaux IPv4 / CIDR',
    navLabel: 'Sous-réseaux CIDR',
    summary: 'Adresse réseau, broadcast, plage d\'hôtes, wildcard et représentation binaire.',
    mount: mountCidr,
  },
  {
    id: 'jwt',
    title: 'Décodeur et inspecteur JWT',
    navLabel: 'Inspecteur JWT',
    summary: 'Décodage Base64URL du header et du payload, contrôle des dates et de l\'algorithme.',
    mount: mountJwt,
  },
  {
    id: 'firewall',
    title: 'Générateur de règles pare-feu Linux',
    navLabel: 'Pare-feu ufw / nftables',
    summary: 'Commandes ufw et syntaxe nftables équivalentes, prêtes à copier.',
    mount: mountFirewall,
  },
  {
    id: 'encoding',
    title: 'Encodage et empreintes cryptographiques',
    navLabel: 'Encodage / Hachage',
    summary: 'Base64, Base64URL, URL, hexadécimal et SHA-256/384/512 via Web Crypto.',
    mount: mountEncoding,
  },
  {
    id: 'headers',
    title: 'En-têtes HTTP de sécurité',
    navLabel: 'En-têtes HTTP',
    summary: 'Analyse d\'en-têtes bruts (curl -sI) et génération pour Vercel et Nginx.',
    mount: mountHeaders,
  },
  {
    id: 'docs',
    title: 'Documentation et glossaire',
    navLabel: 'Documentation',
    summary: 'Prise en main, fondamentaux, mode d\'emploi de chaque outil, exemples terrain et glossaire de A à Z.',
    mount: mountDocs,
  },
];

export const DEFAULT_TOOL = TOOLS[0]!;
