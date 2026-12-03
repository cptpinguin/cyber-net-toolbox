/**
 * Rubrique « Exemples » : au moins trois scénarios concrets par outil, chacun
 * structuré Contexte -> Étapes -> Interprétation -> Pièges.
 *
 * Données d'exemple : adresses de documentation (RFC 5737) et domaines
 * réservés (RFC 2606 / 6761). Ne jamais remplacer par des données réelles.
 */
import { UFW_MAX_PORT_SLOTS } from '../tools/firewall/firewall';
import { c, callout, code, go, p, t, table, ul } from './build';
import type { Scenario } from './model';
import { ADMIN_SCENARIOS } from './scenarios-admin';

/* ================================================================== */
/* Sous-réseaux CIDR                                                   */
/* ================================================================== */

const CIDR: readonly Scenario[] = [
  {
    id: 'cidr-decouper-26',
    tool: 'cidr',
    title: 'Découper un /24 en quatre /26 pour séparer des services',
    level: 'débutant',
    keywords: ['découpage', 'subnetting', 'vlan', 'plan d\'adressage'],
    context: [
      p('Une petite entreprise utilise ', c('192.168.10.0/24'), ' : 254 machines possibles, toutes dans le même ', t('réseau', 'sous-reseau'), '. Vous devez séparer quatre services (postes, ', t('serveurs', 'client-serveur'), ', imprimantes, invités) pour que le ', t('pare-feu'), ' filtre entre eux.'),
    ],
    steps: [
      ['Ouvrez le ', go('cidr', 'calculateur'), ' et saisissez ', c('192.168.10.0/26'), '.'],
      ['Notez le ', t('broadcast'), ' (', c('192.168.10.63'), ') et la plage utilisable (', c('.1'), ' à ', c('.62'), ').'],
      ['Le sous-réseau suivant commence juste après le broadcast : saisissez ', c('192.168.10.64/26'), ', puis ', c('192.168.10.128/26'), ' et ', c('192.168.10.192/26'), '.'],
    ],
    interpretation: [
      table('Plan d\'adressage obtenu', ['Service', 'Réseau', 'Plage utilisable', 'Broadcast'], [
        ['Postes', [c('192.168.10.0/26')], '.1 à .62', '.63'],
        ['Serveurs', [c('192.168.10.64/26')], '.65 à .126', '.127'],
        ['Imprimantes', [c('192.168.10.128/26')], '.129 à .190', '.191'],
        ['Invités', [c('192.168.10.192/26')], '.193 à .254', '.255'],
      ]),
      p('Passer de /24 à /26 emprunte 2 ', t('bits', 'bit'), ' à la partie ', t('hôte', 'hote'), ' : 2² = 4 sous-réseaux de 2⁶ = 64 adresses, dont 62 utilisables. On perd 6 adresses au total (une ', t('adresse réseau', 'adresse-reseau'), ' et une de broadcast par sous-réseau).'),
    ],
    pitfalls: [
      ['Chaque sous-réseau doit commencer sur un multiple de sa taille (0, 64, 128, 192) : ', c('192.168.10.50/26'), ' n\'est pas un début de réseau, l\'outil le signale.'],
      ['Prévoyez la croissance : un service qui atteindra 70 machines a besoin d\'un /25, pas d\'un /26.'],
      ['Chaque sous-réseau a besoin de sa ', t('passerelle'), ', habituellement la première adresse utilisable.'],
    ],
  },
  {
    id: 'cidr-depanner-masque',
    tool: 'cidr',
    title: 'Dépanner un poste qui ne joint pas l\'imprimante',
    level: 'intermédiaire',
    keywords: ['dépannage', 'masque', 'passerelle', 'imprimante'],
    context: [
      p('Un poste configuré en ', c('192.168.1.130'), ' avec le masque ', c('255.255.255.128'), ' n\'arrive pas à imprimer sur ', c('192.168.1.20'), ', alors que ses collègues en ', c('/24'), ' y parviennent. La ', t('passerelle'), ' de tous est ', c('192.168.1.1'), '.'),
    ],
    steps: [
      ['Dans le ', go('cidr', 'calculateur'), ', saisissez ', c('192.168.1.130 255.255.255.128'), ' (l\'adresse puis le ', t('masque'), ', séparés par une espace).'],
      ['Lisez le résultat : réseau ', c('192.168.1.128/25'), ', plage ', c('.129'), ' à ', c('.254'), '.'],
      ['Saisissez ensuite ', c('192.168.1.20/24'), ' : l\'imprimante est dans ', c('192.168.1.0/24'), '.'],
    ],
    interpretation: [
      p('Avec son masque ', c('/25'), ', le poste croit que ', c('192.168.1.20'), ' est hors de son ', t('réseau', 'sous-reseau'), ' : il envoie donc le trafic à sa passerelle ', c('192.168.1.1'), '... qui est elle aussi hors de son réseau. Le poste ne peut même pas la joindre : rien ne sort.'),
      callout('ok', 'Correction', 'Remettez le masque ', c('255.255.255.0'), ' sur le poste, comme ses collègues. Un même segment physique doit avoir un seul masque.'),
    ],
    pitfalls: [
      ['Un masque erroné ne produit aucune erreur explicite : la machine se croit simplement dans un autre réseau.'],
      ['Comparez toujours les masques de deux machines qui ne se joignent pas, avant de soupçonner le câble ou le ', t('pare-feu'), '.'],
      ['Sous Linux, ', c('ip -4 addr'), ' affiche l\'adresse et le préfixe ; sous Windows, ', c('ipconfig'), '.'],
    ],
  },
  {
    id: 'cidr-wildcard-acl',
    tool: 'cidr',
    title: 'Comprendre un wildcard mask dans une ACL Cisco',
    level: 'intermédiaire',
    keywords: ['acl', 'cisco', 'wildcard', 'ospf', 'masque inverse'],
    context: [
      p('Vous reprenez la configuration d\'un routeur Cisco et lisez ', c('access-list 20 permit 10.20.0.0 0.0.255.255'), '. Il s\'agit d\'une ', t('ACL', 'acl'), ' : quelles adresses autorise-t-elle ?'),
    ],
    steps: [
      ['Collez ', c('10.20.0.0 0.0.255.255'), ' dans le ', go('cidr', 'calculateur'), '.'],
      ['L\'outil répond « Masque non contigu » et précise qu\'il s\'agit probablement d\'un ', t('masque inverse', 'wildcard'), ', dont le masque correspondant est ', c('255.255.0.0'), '.'],
      ['Saisissez ', c('10.20.0.0/16'), ' pour obtenir la plage complète.'],
    ],
    interpretation: [
      p('L\'ACL autorise ', c('10.20.0.0'), ' à ', c('10.20.255.255'), ', soit 65 536 adresses : les deux premiers ', t('octets', 'octet'), ' doivent correspondre (0 dans le wildcard), les deux derniers sont libres (255).'),
    ],
    pitfalls: [
      ['Saisir un wildcard dans un champ « masque » d\'un système Linux ou Windows crée une configuration absurde, sans forcément d\'erreur.'],
      ['Un wildcard peut être non contigu (', c('0.0.255.0'), '), contrairement à un masque : l\'outil ne traite que les wildcards contigus, les plus courants.'],
      ['Sur Cisco, ', c('host 10.20.0.5'), ' équivaut au wildcard ', c('0.0.0.0'), ' et ', c('any'), ' à ', c('255.255.255.255'), '.'],
    ],
  },
  {
    id: 'cidr-cgnat',
    tool: 'cidr',
    title: 'Pourquoi je ne peux pas ouvrir de port vers mon serveur : le CGNAT',
    level: 'intermédiaire',
    keywords: ['cgnat', 'box', 'redirection de port', 'auto-hébergement', '100.64'],
    context: [
      p('Vous hébergez un ', t('serveur', 'client-serveur'), ' chez vous et configurez une redirection de ', t('port'), ' sur la box. Depuis l\'extérieur, rien ne répond. L\'interface de la box affiche l\'adresse WAN (côté Internet) ', c('100.72.14.9'), '.'),
    ],
    steps: [
      ['Saisissez ', c('100.72.14.9/32'), ' dans le ', go('cidr', 'calculateur'), '.'],
      ['Lisez le badge de portée : « Espace partagé ', t('CGNAT', 'cgnat'), ' », plage ', c('100.64.0.0/10'), ', RFC 6598.'],
    ],
    interpretation: [
      p('Votre box n\'a pas d\'adresse publique à elle : l\'opérateur fait du ', t('NAT', 'nat'), ' à grande échelle et partage une même adresse publique entre de nombreux abonnés. La redirection de port de la box ne sert à rien, car le flux entrant s\'arrête chez l\'opérateur.'),
      ul(
        ['Demandez une ', t('adresse IPv4', 'ipv4'), ' dédiée (ou « fixe ») à l\'opérateur, souvent possible gratuitement ou en option ;'],
        ['utilisez IPv6 (successeur d\'IPv4, avec des adresses publiques pour chaque machine), si votre réseau et vos clients le permettent ;'],
        ['ou passez par un ', t('VPN', 'vpn'), ' vers un ', t('VPS', 'vps'), ' qui, lui, a une adresse publique.'],
      ),
    ],
    pitfalls: [
      ['Ne confondez pas ', c('100.64.0.0/10'), ' avec une adresse publique ordinaire : elle commence par 100 mais n\'est pas routable sur Internet.'],
      ['Certains services de « tunnel » tiers résolvent le problème, mais font transiter tout votre trafic chez eux : évaluez ce risque avant de les adopter.'],
    ],
  },
];

/* ================================================================== */
/* Pare-feu ufw / nftables                                             */
/* ================================================================== */

const FIREWALL: readonly Scenario[] = [
  {
    id: 'fw-securiser-vps',
    tool: 'firewall',
    title: 'Sécuriser un VPS neuf sans se bloquer dehors',
    level: 'débutant',
    keywords: ['vps', 'ssh', 'premier démarrage', 'lockout', 'socle'],
    context: [
      p('Vous venez de louer un ', t('VPS', 'vps'), ' sous Ubuntu. Tous les services sont exposés à Internet. Vous l\'administrez en ', t('SSH', 'ssh'), ' depuis le bureau, dont l\'adresse publique est ', c('203.0.113.10'), '.'),
    ],
    steps: [
      ['Dans le ', go('firewall', 'générateur'), ', choisissez « Autoriser », ', t('protocole'), ' ', t('TCP', 'tcp'), ', ', t('port'), ' ', c('22'), ', source ', c('203.0.113.10'), ', commentaire ', c('SSH admin'), '.'],
      ['Copiez la règle ', t('ufw'), ' générée et exécutez-la AVANT d\'activer le ', t('pare-feu'), '.'],
      ['Exécutez ensuite le socle (', c('default deny incoming'), ', etc.), puis ', c('sudo ufw enable'), '.'],
      ['Sans fermer votre session, ouvrez une seconde connexion SSH pour vérifier que l\'accès fonctionne toujours.'],
    ],
    interpretation: [
      code('Commandes obtenues', [
        'sudo ufw allow from 203.0.113.10 to any port 22 proto tcp comment \'SSH admin\'',
        'sudo ufw default deny incoming',
        'sudo ufw default allow outgoing',
        'sudo ufw enable',
      ].join('\n')),
      p('Seule l\'adresse du bureau peut se connecter en SSH ; tout le reste du trafic entrant est refusé par la ', t('politique par défaut', 'politique-defaut'), '.'),
    ],
    pitfalls: [
      ['Activer le ', t('pare-feu'), ' avant d\'autoriser SSH coupe votre session : vous n\'auriez plus que la console de secours de l\'hébergeur.'],
      ['Si votre adresse publique change (connexion domestique), restreindre SSH à une adresse vous enferme dehors : utilisez plutôt un ', t('VPN', 'vpn'), ' ou la règle ', c('limit'), ' du socle.'],
      ['Gardez toujours une session ouverte pendant une modification du pare-feu.'],
    ],
  },
  {
    id: 'fw-serveur-web',
    tool: 'firewall',
    title: 'Ouvrir un serveur web (HTTP, HTTPS et HTTP/3)',
    level: 'débutant',
    keywords: ['web', '80', '443', 'http3', 'quic', 'nginx'],
    context: [
      p('Votre ', t('VPS', 'vps'), ' héberge un site servi par ', t('Nginx', 'nginx'), '. Il doit accepter le web de partout, mais l\'administration ', t('SSH', 'ssh'), ' ne doit venir que du ', t('VPN', 'vpn'), ' de l\'équipe (', c('10.8.0.0/24'), ').'),
    ],
    steps: [
      ['Règle 1 : « Autoriser », ', t('TCP', 'tcp'), ', ', t('ports', 'port'), ' ', c('80,443'), ', source vide (toutes), commentaire ', c('Web'), '.'],
      ['Règle 2 : « Autoriser », ', t('UDP', 'udp'), ', port ', c('443'), ', commentaire ', c('HTTP3'), ' (', t('HTTP', 'http'), '/3 utilise QUIC, un transport chiffré sur UDP).'],
      ['Règle 3 : « Autoriser », TCP, port ', c('22'), ', source ', c('10.8.0.0/24'), ', commentaire ', c('SSH via VPN'), '.'],
    ],
    interpretation: [
      p('Le ', go('firewall', 'générateur'), ' accepte une liste de ports (', c('80,443'), ') à condition de choisir un ', t('protocole'), ' : avec ', t('ufw'), ', une liste impose ', c('proto tcp'), ' ou ', c('proto udp'), '. Une même règle peut contenir jusqu\'à ', String(UFW_MAX_PORT_SLOTS), ' ports (une plage compte pour deux).'),
      p('Le web reste joignable de partout, comme il se doit, et l\'avertissement « service sensible exposé » ne concerne pas les ports 80 et 443.'),
    ],
    pitfalls: [
      ['N\'ouvrez pas le port 80 « juste pour les tests » sans redirection vers HTTPS : le trafic en clair resterait possible.'],
      ['Si le site est derrière un ', t('reverse proxy', 'reverse-proxy'), ' ou un CDN (réseau de diffusion qui sert le site à votre place), limitez les ports web aux adresses de ce service, sinon on peut le contourner.'],
    ],
  },
  {
    id: 'fw-bloquer-ip',
    tool: 'firewall',
    title: 'Bloquer une adresse qui attaque le serveur',
    level: 'intermédiaire',
    keywords: ['blocage', 'deny', 'insert', 'attaque', 'fail2ban', 'brute force'],
    context: [
      p('Les journaux de ', t('SSH', 'ssh'), ' (', c('journalctl -u ssh'), ') montrent des milliers d\'échecs de connexion depuis ', c('198.51.100.23'), ' : une attaque par ', t('force brute', 'brute-force'), '. Une règle autorisant SSH existe déjà.'),
    ],
    steps: [
      ['Dans le ', go('firewall', 'générateur'), ', choisissez « Bloquer », ', t('protocole'), ' « Tous », source ', c('198.51.100.23'), ', commentaire ', c('Brute force SSH'), '.'],
      ['Lisez l\'avertissement : ', t('ufw'), ' applique la première règle correspondante, il faut donc insérer le blocage en tête.'],
      ['Exécutez ', c('sudo ufw insert 1 deny from 198.51.100.23 comment \'Brute force SSH\''), ', puis vérifiez avec ', c('sudo ufw status numbered'), '.'],
    ],
    interpretation: [
      p('La règle passe en position 1, avant l\'autorisation SSH : tous les paquets de cette adresse sont ignorés en silence (', t('drop'), ').'),
    ],
    pitfalls: [
      ['Ajoutée en fin de liste (', c('ufw deny'), ' sans ', c('insert'), '), la règle n\'a aucun effet sur SSH, déjà autorisé plus haut.'],
      ['Si vous saisissez ', c('198.51.100.23/24'), ', l\'outil normalise en ', c('198.51.100.0/24'), ' et vous prévient : vous bloqueriez 256 adresses, peut-être des ', t('clients', 'client-serveur'), ' légitimes.'],
      ['Bloquer à la main ne passe pas à l\'échelle : Fail2ban (outil qui bannit automatiquement les adresses après plusieurs échecs) ou une ', t('authentification'), ' par clé seulement sont des solutions durables.'],
    ],
  },
  {
    id: 'fw-udp-wireguard-dns',
    tool: 'firewall',
    title: 'Services UDP : WireGuard et serveur DNS',
    level: 'intermédiaire',
    keywords: ['udp', 'wireguard', 'dns', '51820', '53', 'tcp + udp'],
    context: [
      p('Vous installez un ', t('VPN', 'vpn'), ' WireGuard sur votre ', t('serveur', 'client-serveur'), ' et un résolveur ', t('DNS', 'dns'), ' pour le réseau local ', c('192.168.1.0/24'), '. Sans règle adaptée, les clients restent bloqués.'),
    ],
    steps: [
      ['WireGuard : « Autoriser », ', t('protocole'), ' ', t('UDP', 'udp'), ', ', t('port'), ' ', c('51820'), ', source vide, commentaire ', c('WireGuard'), '.'],
      ['DNS : « Autoriser », protocole « ', t('TCP', 'tcp'), ' + UDP », port ', c('53'), ', source ', c('192.168.1.0/24'), ', commentaire ', c('DNS local'), '.'],
      ['Comparez les sorties ', t('ufw'), ' et ', t('nftables'), ' : nftables écrit ', c('meta l4proto { tcp, udp }'), ' pour couvrir les deux.'],
    ],
    interpretation: [
      p('WireGuard n\'utilise que UDP : une règle ', t('TCP', 'tcp'), ' ne servirait à rien. Il ne répond à aucun paquet non authentifié, si bien qu\'un scanner ne le voit pas, même ouvert.'),
      p('Le DNS répond en UDP pour les requêtes courtes, mais bascule en TCP pour les grandes réponses (DNSSEC, transferts de zone). Ouvrir les deux évite des pannes intermittentes difficiles à diagnostiquer.'),
    ],
    pitfalls: [
      ['N\'exposez jamais un résolveur DNS à tout Internet : il servirait à des attaques par amplification (réponses volumineuses envoyées vers une victime). Restreignez la source au réseau local.'],
      ['Le ', t('pare-feu'), ' de l\'hébergeur (souvent dans son interface web) s\'ajoute à celui du serveur : ouvrez le port aux deux endroits.'],
    ],
  },
];

/* ================================================================== */
/* Inspecteur JWT                                                      */
/* ================================================================== */

const JWT: readonly Scenario[] = [
  {
    id: 'jwt-401-expire',
    tool: 'jwt',
    title: 'Diagnostiquer une erreur 401 : jeton expiré ?',
    level: 'débutant',
    keywords: ['401', 'unauthorized', 'expiré', 'exp', 'bearer'],
    context: [
      p('Une application web affiche « Session expirée » ou son ', t('API', 'api'), ' renvoie le ', t('code d\'état', 'code-etat'), ' 401. Vous voulez savoir si le ', t('jeton'), ' est en cause.'),
    ],
    steps: [
      ['Ouvrez les ', t('outils de développement (F12)', 'f12'), ', onglet Réseau, et cliquez sur la requête en échec.'],
      ['Dans les en-têtes de requête, copiez la valeur de ', c('Authorization'), ' (le préfixe ', c('Bearer '), ' est accepté par l\'outil).'],
      ['Collez-la dans l\'', go('jwt', 'inspecteur'), ' et lisez le statut et la ligne ', c('exp'), '.'],
    ],
    interpretation: [
      p('Si le statut est « Expiré », la date d\'', c('exp'), ' est passée : le ', t('serveur', 'client-serveur'), ' refuse logiquement le jeton. L\'application aurait dû le renouveler (jeton de rafraîchissement) ou renvoyer vers la connexion.'),
      p('La réponse du serveur contient souvent ', c('WWW-Authenticate: Bearer error="invalid_token"'), ', qui confirme le diagnostic.'),
    ],
    pitfalls: [
      ['Un jeton de production valide est un mot de passe temporaire : ne le collez jamais dans un site en ligne, et effacez-le de l\'outil après usage (bouton « Effacer »).'],
      ['L\'heure de votre poste compte : si elle est fausse, l\'outil (comme le navigateur) se trompe sur « expiré ».'],
    ],
  },
  {
    id: 'jwt-401-403-valide',
    tool: 'jwt',
    title: 'Le jeton n\'est pas expiré mais l\'accès est refusé',
    level: 'intermédiaire',
    keywords: ['403', 'forbidden', 'aud', 'scope', 'nbf', 'horloge'],
    context: [
      p('L\'', t('API', 'api'), ' renvoie 401 ou 403 alors que l\'', go('jwt', 'inspecteur'), ' affiche un ', t('jeton'), ' encore valide plusieurs heures.'),
    ],
    steps: [
      ['Vérifiez ', c('aud'), ' : le jeton est-il destiné à cette API ? Un jeton émis pour ', c('api.example.org'), ' est refusé par ', c('admin.example.org'), '.'],
      ['Vérifiez les droits (', c('scope'), ', ', c('roles'), ') dans la ', t('charge utile', 'payload'), '.'],
      ['Vérifiez ', c('nbf'), ' : statut « Pas encore valide » ? Comparez l\'heure du ', t('serveur', 'client-serveur'), ' avec ', c('timedatectl'), '.'],
    ],
    interpretation: [
      table('Lire le code d\'erreur', ['Code', 'Sens', 'Cause probable'], [
        ['401', 'Non authentifié', ['Jeton rejeté : ', t('signature'), ' invalide, ', c('aud'), ' ou ', c('iss'), ' inattendus, horloge décalée']],
        ['403', 'Interdit', 'Jeton accepté, mais droits insuffisants pour cette action'],
      ]),
    ],
    pitfalls: [
      ['L\'inspecteur ne vérifie pas la signature : un jeton « valide » à l\'écran peut être refusé parce qu\'il a été signé avec une autre clé (par exemple après une rotation de clés).'],
      ['Quelques secondes de décalage d\'horloge entre serveurs suffisent à rejeter un jeton tout juste émis : synchronisez-les avec NTP (', t('protocole'), ' de mise à l\'heure).'],
    ],
  },
  {
    id: 'jwt-audit-ctf',
    tool: 'jwt',
    title: 'Auditer un jeton en TP ou en CTF autorisé',
    level: 'avancé',
    keywords: ['audit', 'ctf', 'pentest', 'none', 'confusion', 'kid'],
    context: [
      p('Dans un TP de sécurité ou un CTF (compétition de sécurité où l\'on attaque des cibles prévues pour cela), vous récupérez un ', t('JWT', 'jwt'), ' après connexion. Vous cherchez les faiblesses classiques.'),
      callout('danger', 'Cadre légal', 'Tester un système sans autorisation écrite est une infraction (article 323-1 du Code pénal). Ces techniques ne s\'appliquent qu\'à un environnement d\'entraînement ou à un audit contractuel.'),
    ],
    steps: [
      ['Collez le ', t('jeton'), ' dans l\'', go('jwt', 'inspecteur'), ' et lisez les constats, du plus grave au moins grave.'],
      ['Notez l\'algorithme : ', t('HS256', 'hmac'), ' suggère un secret partagé, à tester contre une liste de mots de passe faibles avec un outil dédié.'],
      ['Repérez ', c('jku'), ', ', c('x5u'), ' ou un ', c('kid'), ' suspect (chemin de fichier, apostrophe) : le ', t('serveur', 'client-serveur'), ' pourrait charger une clé choisie par l\'attaquant.'],
      ['Pour tester ', c('alg: none'), ', encodez ', c('{"alg":"none","typ":"JWT"}'), ' en ', t('Base64URL', 'base64url'), ' avec l\'', go('encoding', 'outil d\'encodage'), ' (', c('eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0'), '), puis assemblez ', c('en-tête.charge.'), ' avec une ', t('signature'), ' vide.'],
    ],
    interpretation: [
      p('Si l\'application accepte le jeton modifié, la vérification est absente ou contournable : c\'est une vulnérabilité critique (contrôle d\'accès cassé, OWASP Top 10 A01).'),
    ],
    pitfalls: [
      ['Essayez aussi les variantes de casse (', c('None'), ', ', c('NONE'), ') : certains filtres ne bloquent que ', c('none'), ' en minuscules.'],
      ['Dans un rapport, ne recopiez jamais un jeton valide de la cible : masquez la signature.'],
    ],
  },
];

/* ================================================================== */
/* Encodage / Hachage                                                  */
/* ================================================================== */

const ENCODING: readonly Scenario[] = [
  {
    id: 'enc-verifier-iso',
    tool: 'encoding',
    title: 'Vérifier l\'intégrité d\'une image ISO téléchargée',
    level: 'débutant',
    keywords: ['iso', 'sha256sum', 'téléchargement', 'intégrité', 'fichier'],
    context: [
      p('Vous téléchargez l\'image d\'installation d\'une distribution Linux légère (moins de 512 Mio, la limite de l\'outil). Le site publie à côté un fichier ', c('.sha256'), ' contenant l\'', t('empreinte', 'hash'), ' attendue.'),
    ],
    steps: [
      ['Dans l\'', go('encoding', 'outil Encodage / Hachage'), ', section « Empreinte de fichier », choisissez l\'image ISO.'],
      ['Collez le contenu du fichier ', c('.sha256'), ' dans « Empreinte attendue » : la sortie de ', c('sha256sum'), ' (empreinte suivie du nom) est acceptée.'],
      ['L\'outil déduit l\'algorithme de la longueur (64 caractères : ', t('SHA-256', 'sha-256'), ') et affiche « Correspond » ou « Différente ».'],
    ],
    interpretation: [
      p('« Correspond » prouve que le fichier est identique, ', t('octet'), ' par octet, à celui dont l\'éditeur a publié l\'empreinte. « Différente » signale un téléchargement corrompu ou modifié : supprimez le fichier.'),
      p('Le fichier ne quitte jamais votre machine : il est lu par le navigateur et haché par Web Crypto (fonctions cryptographiques intégrées au navigateur).'),
    ],
    pitfalls: [
      ['Si l\'empreinte vient du même site que le fichier, elle ne prouve pas l\'authenticité : vérifiez aussi la ', t('signature'), ' GPG du fichier d\'empreintes (voir les fondamentaux).'],
      ['Au-delà de 512 Mio, utilisez ', c('sha256sum fichier.iso'), ' en ', t('ligne de commande', 'cli'), '.'],
    ],
  },
  {
    id: 'enc-basic-auth',
    tool: 'encoding',
    title: 'Décoder un en-tête Authorization: Basic trouvé dans un journal',
    level: 'débutant',
    keywords: ['basic auth', 'base64', 'mot de passe', 'journal', 'kubernetes'],
    context: [
      p('En analysant un journal de ', t('reverse proxy', 'reverse-proxy'), ', vous trouvez la ligne ', c('Authorization: Basic YWRtaW46UzNjcjN0IQ=='), '. Est-ce sensible ?'),
    ],
    steps: [
      ['Dans l\'', go('encoding', 'outil Encodage / Hachage'), ', choisissez le mode « Décoder » et le format ', t('Base64', 'base64'), '.'],
      ['Collez ', c('YWRtaW46UzNjcjN0IQ=='), ' (sans le mot « Basic »).'],
    ],
    interpretation: [
      p('Le résultat est ', c('admin:S3cr3t!'), ' : identifiant et mot de passe, en clair. L\'', t('authentification'), ' ', t('HTTP', 'http'), ' « Basic » (RFC 7617) n\'est qu\'un encodage : sans ', t('TLS', 'tls'), ', toute personne sur le chemin réseau lit le mot de passe.'),
      callout('danger', 'Conduite à tenir', 'Considérez ce mot de passe comme compromis : faites-le changer, puis supprimez ou masquez ces lignes dans les journaux.'),
    ],
    pitfalls: [
      ['Même chose pour les Secrets Kubernetes (orchestrateur de conteneurs) : leurs valeurs sont en Base64, pas chiffrées.'],
      ['Ne collez pas un vrai secret d\'entreprise dans un outil en ligne pour le décoder : c\'est justement le cas d\'usage de cet outil local.'],
    ],
  },
  {
    id: 'enc-lien-phishing',
    tool: 'encoding',
    title: 'Analyser un lien d\'hameçonnage encodé',
    level: 'intermédiaire',
    keywords: ['phishing', 'hameçonnage', 'url', 'redirection', 'percent-encoding'],
    context: [
      p('Un courriel suspect contient un lien vers un site connu, avec un paramètre ', c('redirect='), ' suivi d\'une longue suite de ', c('%3A%2F%2F'), '. Où mène-t-il vraiment ?'),
    ],
    steps: [
      ['Copiez le lien SANS cliquer dessus (clic droit, « Copier l\'adresse du lien »).'],
      ['Dans l\'', go('encoding', 'outil Encodage / Hachage'), ', mode « Décoder », format URL, collez la valeur du paramètre.'],
      ['Si le résultat contient encore des ', c('%'), ', décodez une seconde fois : c\'est un double encodage, une technique de dissimulation.'],
    ],
    interpretation: [
      p('Exemple : ', c('https%3A%2F%2Fbanque-securite.example%2Fverif%3Fid%3D42'), ' se décode en ', c('https://banque-securite.example/verif?id=42'), '. Le site connu sert de tremplin (redirection ouverte) vers un faux site.'),
    ],
    pitfalls: [
      ['Ne visitez pas le lien « pour voir » : signalez-le à l\'équipe sécurité selon la procédure de votre entreprise.'],
      ['Le paramètre peut contenir l\'adresse courriel de la victime : c\'est une donnée personnelle, à ne pas recopier dans un ticket public.'],
    ],
  },
  {
    id: 'enc-echo-printf',
    tool: 'encoding',
    title: 'Mon empreinte ne correspond pas à celle du terminal',
    level: 'intermédiaire',
    keywords: ['echo', 'printf', 'retour à la ligne', 'crlf', 'sha256sum'],
    context: [
      p('Vous hachez le texte ', c('hello'), ' dans l\'outil, puis avec ', c('echo hello | sha256sum'), ' dans un ', t('terminal', 'cli'), '. Les deux ', t('empreintes', 'hash'), ' diffèrent.'),
    ],
    steps: [
      ['Dans le terminal, comparez ', c('echo hello | sha256sum'), ' et ', c('printf \'%s\' hello | sha256sum'), '.'],
      ['Comparez avec l\'', go('encoding', 'outil Encodage / Hachage'), ' : c\'est la sortie de ', c('printf'), ' qui correspond.'],
    ],
    interpretation: [
      code('La différence en une commande', [
        'echo hello | xxd',
        '00000000: 6865 6c6c 6f0a        hello.',
      ].join('\n')),
      p(c('echo'), ' ajoute un retour à la ligne (l\'', t('octet'), ' ', c('0a'), ') : on hache 6 octets au lieu de 5. L\'outil hache exactement les octets ', t('UTF-8', 'utf-8'), ' du texte saisi, sans retour à la ligne final.'),
    ],
    pitfalls: [
      ['Utilisez ', c('echo -n'), ' ou, plus portable, ', c('printf \'%s\''), '.'],
      ['Un fichier créé sous Windows termine ses lignes par ', c('0d 0a'), ' (CRLF) : son empreinte diffère de la même ligne écrite sous Linux.'],
    ],
  },
];

/* ================================================================== */
/* En-têtes HTTP                                                       */
/* ================================================================== */

const HEADERS: readonly Scenario[] = [
  {
    id: 'hdr-auditer-site',
    tool: 'headers',
    title: 'Auditer les en-têtes de sécurité d\'un site',
    level: 'débutant',
    keywords: ['audit', 'curl', 'redirection', 'score'],
    context: [
      p('Vous devez évaluer rapidement la configuration d\'un site (le vôtre, ou un site que vous êtes autorisé à auditer) : ses ', t('en-têtes de sécurité', 'en-tete'), ' sont-ils en place ?'),
    ],
    steps: [
      ['Dans un ', t('terminal', 'cli'), ', exécutez ', c('curl -sIL https://example.org'), '.'],
      ['Collez toute la sortie dans l\'', go('headers', 'analyseur'), ' : avec ', c('-L'), ', il analyse la dernière réponse, après les redirections.'],
      ['Lisez les constats triés par gravité, puis cliquez sur les termes inconnus pour ouvrir le glossaire.'],
    ],
    interpretation: [
      p('Une ', t('CSP', 'csp'), ' absente ou contenant ', c('\'unsafe-inline\''), ' et un ', t('HSTS', 'hsts'), ' absent sont les deux constats les plus importants. Un ', t('cookie'), ' sans ', c('HttpOnly'), ' ni ', c('Secure'), ' vient juste après.'),
    ],
    pitfalls: [
      [c('-I'), ' envoie une requête ', t('HEAD', 'methode-http'), ' : certains ', t('serveurs', 'client-serveur'), ' y répondent avec d\'autres en-têtes qu\'en GET. En cas de doute, utilisez ', c('curl -s -D - -o /dev/null URL'), '.'],
      ['Les en-têtes peuvent différer selon la page : testez aussi une page de connexion ou d\'', t('API', 'api'), '.'],
      ['Sous Windows PowerShell, écrivez ', c('curl.exe'), ' : « curl » seul y désigne une autre commande (voir l\'onglet « Modes d\'emploi », outil d\'en-têtes).'],
    ],
  },
  {
    id: 'hdr-nginx',
    tool: 'headers',
    title: 'Ajouter les en-têtes de sécurité à Nginx',
    level: 'intermédiaire',
    keywords: ['nginx', 'add_header', 'always', 'configuration'],
    context: [
      p('Votre site est servi par ', t('Nginx', 'nginx'), ' et l\'audit précédent signale l\'absence de ', t('CSP', 'csp'), ' et de ', t('HSTS', 'hsts'), '.'),
    ],
    steps: [
      ['Dans le ', go('headers', 'générateur'), ', choisissez le profil (site statique, ', t('SPA', 'spa'), ' ou ', t('API', 'api'), ') et cochez les options utiles.'],
      ['Copiez la sortie Nginx dans le bloc ', c('server'), ' concerné, après avoir sauvegardé le fichier (', c('sudo cp site.conf site.conf.bak'), ').'],
      ['Testez la syntaxe, puis rechargez :'],
    ],
    interpretation: [
      code('Tester puis appliquer sans coupure', 'sudo nginx -t && sudo systemctl reload nginx'),
      p(c('nginx -t'), ' vérifie la configuration sans l\'appliquer ; ', c('&&'), ' n\'exécute le rechargement que si le test réussit ; ', c('reload'), ' applique sans couper les connexions en cours.'),
      p('Rejouez l\'audit avec ', c('curl -sI'), ' : les constats doivent avoir disparu.'),
    ],
    pitfalls: [
      ['Piège majeur : un ', c('add_header'), ' dans un bloc ', c('location'), ' annule TOUS les ', c('add_header'), ' hérités du bloc ', c('server'), '. Répétez-les ou utilisez un fichier commun inclus partout.'],
      ['Sans le mot-clé ', c('always'), ', Nginx n\'ajoute pas les en-têtes aux réponses d\'erreur (404, 500).'],
    ],
  },
  {
    id: 'hdr-spa-connect-src',
    tool: 'headers',
    title: 'Une SPA bloquée par sa CSP : « Refused to connect »',
    level: 'avancé',
    keywords: ['spa', 'connect-src', 'refused to connect', 'report-only', 'vercel'],
    context: [
      p('Après déploiement d\'une ', t('CSP', 'csp'), ' stricte, votre ', t('SPA', 'spa'), ' ne charge plus ses données. La console affiche : ', c('Refused to connect to https://api.example.org because it violates the following Content Security Policy directive: connect-src \'self\''), '.'),
    ],
    steps: [
      ['Dans le ', go('headers', 'générateur'), ', profil « SPA », ajoutez l\'origine ', c('https://api.example.org'), ' dans le champ des origines autorisées.'],
      ['Le générateur refuse toute origine mal formée ou contenant un chemin : seuls le schéma, l\'', t('hôte', 'hote'), ' et éventuellement le ', t('port'), ' sont admis.'],
      ['Copiez la sortie ', c('vercel.json'), ' ou ', t('Nginx', 'nginx'), ' selon votre hébergement, puis vérifiez avec l\'analyseur.'],
    ],
    interpretation: [
      p('La directive ', c('connect-src'), ' liste les ', t('serveurs', 'client-serveur'), ' que le JavaScript de la page a le droit de contacter. L\'', t('API', 'api'), ' étant sur un autre sous-domaine, elle doit y figurer explicitement. Cette application, elle, utilise ', c('connect-src \'none\''), ' car elle ne contacte rien.'),
      p('L\'API doit aussi autoriser votre site par ', t('CORS', 'cors'), ' : ce sont deux contrôles distincts, l\'un côté page, l\'autre côté API.'),
    ],
    pitfalls: [
      ['Ne « réparez » pas avec ', c('connect-src *'), ' : un script injecté pourrait alors exfiltrer des données vers n\'importe quel site.'],
      ['Pour déployer une nouvelle politique sans rien casser, commencez par l\'en-tête ', c('Content-Security-Policy-Report-Only'), ' : le navigateur signale les violations sans bloquer.'],
    ],
  },
];

export const SCENARIOS: readonly Scenario[] = [...CIDR, ...FIREWALL, ...JWT, ...ENCODING, ...HEADERS, ...ADMIN_SCENARIOS];

