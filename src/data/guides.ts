/**
 * Rubrique « Modes d'emploi » : la notice de chaque outil, écran par écran.
 *
 * Plan identique pour les onze outils (modules d'administration et de
 * cryptographie dans guides-admin.ts) :
 *  1. à quoi sert l'outil (et ce qu'il ne fait pas) ;
 *  2. avant de commencer (prérequis, variantes Windows) ;
 *  3. l'écran, champ par champ ;
 *  4. lire les résultats ;
 *  5. utiliser le résultat, vérifier, annuler ;
 *  6. comment ça marche.
 *
 * Les libellés cités entre guillemets sont ceux affichés par les vues
 * (src/tools/<outil>/view.ts) : les modifier ensemble.
 */
import { MAX_FILE_BYTES } from '../tools/encoding/encoding';
import { COMMENT_MAX_LENGTH } from '../tools/firewall/firewall';
import { b, c, callout, code, go, ol, p, t, table, ul } from './build';
import { CHMOD_GUIDE, DIFF_GUIDE, LVM_GUIDE, REGEX_GUIDE, SECRETS_GUIDE, SSH_GUIDE } from './guides-admin';
import type { DocChapter } from './model';

const MIB = MAX_FILE_BYTES / (1024 * 1024);

/* ================================================================== */
/* Sous-réseaux CIDR                                                   */
/* ================================================================== */

const CIDR: DocChapter = {
  id: 'guide-cidr',
  title: 'Mode d\'emploi : Sous-réseaux CIDR',
  intro: 'Une adresse et un masque en entrée ; en sortie, tout ce qu\'il faut savoir sur le réseau correspondant.',
  tool: 'cidr',
  sections: [
    {
      id: 'cidr-role',
      title: 'À quoi sert l\'outil',
      summary: 'Répondre à « quelles adresses font partie de ce réseau ? » sans calcul à la main.',
      keywords: ['calculateur', 'utilité', 'ipcalc'],
      blocks: [
        p('Le calculateur prend une ', t('adresse IPv4', 'ipv4'), ' et son ', t('masque'), ', et en déduit le ', t('sous-réseau', 'sous-reseau'), ' : première et dernière adresse utilisables, ', t('broadcast'), ', nombre de machines possibles, et si l\'adresse est privée ou publique.'),
        p('Cas d\'usage typiques :'),
        ul(
          ['vérifier qu\'une machine et sa ', t('passerelle'), ' sont bien dans le même réseau (panne classique) ;'],
          ['préparer un plan d\'adressage avant d\'installer un réseau ;'],
          ['remplir le champ « Source » du ', go('firewall', 'générateur de pare-feu'), ' avec un réseau exact ;'],
          ['réviser un exercice de cours en vérifiant son propre calcul.'],
        ),
        callout('info', 'Ce qu\'il ne fait pas', 'Il ne modifie la configuration d\'aucune machine, ne traite pas IPv6 (successeur d\'IPv4, avec des adresses de 128 ', t('bits', 'bit'), ') et calcule un seul réseau à la fois : pour découper un réseau en plusieurs, on enchaîne les calculs (voir l\'exemple « Découper un /24 en quatre /26 »).'),
      ],
    },
    {
      id: 'cidr-avant',
      title: 'Avant de commencer : trouver l\'adresse et le masque d\'une machine',
      summary: 'Lire la configuration réseau de son poste, sous Linux ou sous Windows.',
      keywords: ['ip addr', 'ipconfig', 'configuration', 'windows'],
      blocks: [
        p('Il vous faut une adresse et un ', t('masque'), '. Pour analyser votre propre machine, lisez sa configuration (ces commandes ne modifient rien) :'),
        code('Linux', 'ip -4 addr show'),
        p('La ligne ', c('inet 192.168.1.10/24'), ' donne directement l\'adresse et le préfixe. ', c('-4'), ' limite l\'affichage à ', t('IPv4', 'ipv4'), ' ; ', c('addr show'), ' liste les adresses de chaque interface (carte réseau).'),
        code('Windows (PowerShell ou cmd)', 'ipconfig'),
        p('Relevez « Adresse IPv4 » et « ', t('Masque de sous-réseau', 'masque'), ' », puis saisissez-les séparés par une espace : ', c('192.168.1.10 255.255.255.0'), '.'),
      ],
    },
    {
      id: 'cidr-ecran',
      title: 'L\'écran, champ par champ',
      summary: 'Un seul champ, trois formats acceptés, un calcul à chaque frappe.',
      keywords: ['saisie', 'format', 'champ'],
      blocks: [
        p('L\'outil n\'a qu\'un champ : « Adresse ', t('IPv4', 'ipv4'), ' et masque ». Le calcul se refait à chaque caractère tapé : pas de bouton à valider.'),
        table('Formats acceptés', ['Format', 'Exemple', 'Quand l\'utiliser'], [
          [[t('Notation CIDR', 'cidr')], [c('192.168.1.10/24')], 'Le plus courant'],
          ['Adresse puis masque, séparés par une espace', [c('192.168.1.10 255.255.255.0')], 'Valeurs recopiées depuis ipconfig ou une box'],
          ['Adresse puis masque, séparés par /', [c('192.168.1.10/255.255.255.0')], 'Certains équipements réseau'],
        ]),
        p('En cas d\'erreur, un message rouge explique le problème au lieu d\'un résultat faux :'),
        ul(
          [b('Masque non contigu'), ' : les ', t('bits', 'bit'), ' à 1 du masque ne se suivent pas. Si vous avez collé un ', t('wildcard mask', 'wildcard'), ', l\'outil indique le vrai masque correspondant.'],
          [b('Zéro en tête'), ' (', c('010.0.0.1'), ') : refusé, car ambigu (certains logiciels le lisent en octal, la base 8).'],
          [b('Préfixe hors plage'), ' : un préfixe va de ', c('/0'), ' à ', c('/32'), '.'],
        ),
      ],
    },
    {
      id: 'cidr-resultats',
      title: 'Lire les résultats',
      summary: 'Chaque ligne du tableau, l\'avertissement « adresse réseau », la portée et la vue binaire.',
      keywords: ['broadcast', 'plage', 'hôtes', 'portée', 'binaire'],
      blocks: [
        table('Le tableau de résultats', ['Ligne', 'Signification'], [
          [['Réseau ', t('CIDR', 'cidr')], ['Le nom du réseau, à utiliser dans une règle de ', t('pare-feu'), ' ou une route']],
          [[t('Adresse réseau', 'adresse-reseau')], 'Première adresse, réservée : elle désigne le réseau lui-même'],
          [[t('Broadcast')], 'Dernière adresse, réservée : diffusion à toutes les machines du réseau'],
          ['Première / dernière adresse utilisable', 'Les bornes des adresses attribuables à des machines'],
          [[t('Hôtes', 'hote'), ' utilisables (machines)'], 'Combien de machines peuvent recevoir une adresse'],
          ['Total d\'adresses', 'Hôtes utilisables + adresse réseau + broadcast'],
          ['Masque', ['Le ', t('masque'), ' en décimal pointé et en notation /n']],
          ['Masque inverse (wildcard)', ['Utile pour les ', t('ACL', 'acl'), ' Cisco']],
          ['Classe historique', 'Information de cours uniquement : sans effet technique depuis 1993'],
          ['Portée de l\'adresse', ['Badge « Privée », « Publique » ou plage spéciale (', t('CGNAT', 'cgnat'), ', documentation, ', t('boucle locale', 'loopback'), '…), avec sa RFC (document de référence)']],
        ]),
        p('Un bandeau orange « L\'adresse saisie n\'est pas l\'adresse réseau » apparaît si vous tapez l\'adresse d\'une machine (', c('192.168.1.10/24'), ') : ce n\'est pas une erreur, l\'outil indique simplement le nom correct du réseau (', c('192.168.1.0/24'), ').'),
        p('La « Représentation ', t('binaire'), ' » montre les 32 ', t('bits', 'bit'), ' de l\'adresse et du masque. Deux couleurs séparent les bits réseau (fixes pour tout le réseau) des bits hôte (propres à chaque machine) : c\'est la frontière que le masque dessine.'),
        p('Chaque ligne a un bouton « Copier », et « Copier le résumé » copie tout le tableau en texte, pratique pour un rapport ou un ticket.'),
      ],
    },
    {
      id: 'cidr-utiliser',
      title: 'Utiliser le résultat',
      summary: 'Le calculateur ne change rien : c\'est vous qui reportez les valeurs ailleurs.',
      keywords: ['dhcp', 'pare-feu', 'plan d\'adressage'],
      blocks: [
        ol(
          ['Copiez la valeur utile (souvent « Réseau ', t('CIDR', 'cidr'), ' » ou « Plage utilisable »).'],
          ['Reportez-la là où elle sert : champ « Source » du ', go('firewall', 'générateur de pare-feu'), ', plage d\'un ', t('serveur', 'client-serveur'), ' DHCP (service qui distribue les adresses automatiquement), plan d\'adressage, rapport de TP.'],
          ['Pour vérifier une panne, comparez les résultats des deux machines concernées : même « Réseau CIDR » = même réseau, elles peuvent se joindre directement.'],
        ),
        callout('warning', 'Données d\'entreprise', 'Un plan d\'adressage interne décrit l\'architecture de votre employeur : ne le copiez pas dans un support de cours, un forum ou un ticket public.'),
      ],
    },
    {
      id: 'cidr-fonctionnement',
      title: 'Comment ça marche',
      summary: 'Quelques opérations sur des nombres de 32 bits.',
      keywords: ['et logique', 'calcul', 'algorithme'],
      blocks: [
        ol(
          ['L\'adresse est convertie en un seul nombre de 32 ', t('bits', 'bit'), ' (', c('192.168.1.10'), ' devient 3232235786).'],
          ['Le préfixe /24 devient un ', t('masque'), ' : 24 bits à 1 suivis de 8 bits à 0.'],
          ['Adresse ET masque = ', t('adresse réseau', 'adresse-reseau'), ' : les bits ', t('hôte', 'hote'), ' sont remis à zéro.'],
          ['Adresse réseau OU ', t('wildcard'), ' = ', t('broadcast'), ' : les bits hôte sont tous mis à 1.'],
          ['La portée est trouvée en comparant le réseau à une table des plages réservées (', t('RFC 1918', 'rfc-1918'), ', RFC 6598, RFC 5737…).'],
        ),
        p('Pour approfondir les notions utilisées, cliquez sur « Approfondir les notions » en bas de ce mode d\'emploi.'),
      ],
    },
  ],
};

/* ================================================================== */
/* Inspecteur JWT                                                      */
/* ================================================================== */

const JWT: DocChapter = {
  id: 'guide-jwt',
  title: 'Mode d\'emploi : Inspecteur JWT',
  intro: 'Coller un jeton, lire ce qu\'il contient et repérer ce qui pose problème, sans l\'envoyer nulle part.',
  tool: 'jwt',
  sections: [
    {
      id: 'jwt-role',
      title: 'À quoi sert l\'outil',
      summary: 'Lire un jeton et détecter ses faiblesses ; jamais prouver qu\'il est authentique.',
      keywords: ['décoder', 'utilité', 'jwt.io'],
      blocks: [
        p('Un ', t('JWT', 'jwt'), ' est un ', t('jeton'), ' qu\'un site remet après connexion. L\'inspecteur le décode et affiche son contenu en clair : qui il désigne, quand il expire, avec quel algorithme il est ', t('signé', 'signature'), ', et les points dangereux.'),
        ul(
          ['diagnostiquer une erreur 401 (« expiré ? destiné à une autre ', t('API', 'api'), ' ? ») ;'],
          ['vérifier ce qu\'une application stocke dans ses jetons (données personnelles ?) ;'],
          ['repérer les faiblesses classiques lors d\'un TP ou d\'un audit autorisé.'],
        ),
        callout('danger', 'Ce qu\'il ne fait pas', 'Il ne vérifie PAS la ', t('signature'), ' : il faudrait la clé secrète du ', t('serveur', 'client-serveur'), '. Un jeton bien décodé peut être un faux. Seul le serveur peut dire si un jeton est authentique.'),
      ],
    },
    {
      id: 'jwt-avant',
      title: 'Avant de commencer : récupérer un jeton',
      summary: 'Dans l\'onglet Réseau des outils de développement, ou dans le stockage du site.',
      keywords: ['f12', 'authorization', 'bearer', 'localstorage'],
      blocks: [
        ol(
          ['Sur le site concerné, ouvrez les ', t('outils de développement (F12)', 'f12'), ', onglet Réseau, et rechargez la page.'],
          ['Cliquez sur une requête vers l\'', t('API', 'api'), ', puis cherchez l\'en-tête de requête ', c('Authorization: Bearer eyJ…'), '.'],
          ['Copiez la valeur (avec ou sans le mot ', c('Bearer'), ', l\'outil accepte les deux).'],
          ['Autre emplacement fréquent : onglet Application (Chrome) ou Stockage (Firefox), rubrique « Local Storage ».'],
        ),
        p('Pour vous entraîner sans aucun vrai ', t('jeton'), ', utilisez le bouton « Nouvel exemple » : il fabrique un jeton de démonstration dont la ', t('signature'), ' est faite d\'', t('octets', 'octet'), ' aléatoires.'),
        callout('warning', 'Un jeton valide est un mot de passe temporaire', 'Quiconque le possède agit en votre nom jusqu\'à son expiration. Ne collez pas un jeton de production de votre entreprise sur un poste non maîtrisé, et jamais dans un site en ligne.'),
      ],
    },
    {
      id: 'jwt-ecran',
      title: 'L\'écran, champ par champ',
      summary: 'Un champ de saisie et deux boutons.',
      keywords: ['saisie', 'bouton', 'effacer'],
      blocks: [
        table('Éléments de l\'écran', ['Élément', 'Rôle'], [
          [['Champ « ', t('Jeton JWT', 'jwt'), ' »'], ['Collez le ', t('jeton'), ' complet (trois blocs séparés par des points). Le décodage se refait à chaque modification']],
          ['Bouton « Nouvel exemple »', 'Remplace le contenu par un jeton de démonstration, valide encore 50 minutes'],
          ['Bouton « Effacer »', 'Vide le champ. À utiliser après chaque analyse d\'un vrai jeton'],
        ]),
        p('Si le texte collé n\'est pas un jeton (un bloc manquant, un caractère interdit), un message rouge indique la partie fautive.'),
      ],
    },
    {
      id: 'jwt-resultats',
      title: 'Lire les résultats',
      summary: 'Statut, constats de sécurité, contenu décodé et dates en clair.',
      keywords: ['statut', 'expiré', 'constats', 'payload', 'dates'],
      blocks: [
        ol(
          ['Bandeau « ', t('Signature', 'signature'), ' non vérifiée » : rappel permanent de la limite de l\'outil.'],
          [b('Statut'), ' : « Dans sa période de validité », « Expiré », « Pas encore valide (nbf) », « Sans expiration » ou « Validité non déterminable ». À côté : le type de ', t('jeton'), ', l\'algorithme (', c('alg'), ') et la taille de la ', t('signature'), '.'],
          [b('Constats'), ', triés du plus grave au moins grave : Critique, Attention, Info, Conforme. Exemple : ', c('alg: none'), ' en Critique, absence de ', c('aud'), ' en Attention.'],
          [b('En-tête (header)'), ' et ', b('Contenu'), ' (', t('payload'), ') : le ', t('JSON', 'json'), ' décodé, avec un bouton « Copier ». Le contenu liste les ', t('claims', 'claim'), ' : identité, rôle, dates.'],
          [b('Tableau des dates'), ' : ', c('exp'), ', ', c('nbf'), ' et ', c('iat'), ' convertis en heure locale, en UTC (heure universelle) et en durée relative (« dans 2 heures »).'],
        ),
        p('Le statut se met à jour tout seul toutes les 30 secondes : un jeton peut passer à « Expiré » sous vos yeux.'),
      ],
    },
    {
      id: 'jwt-utiliser',
      title: 'Utiliser le résultat',
      summary: 'Conclure le diagnostic, puis effacer le jeton.',
      keywords: ['diagnostic', '401', '403', 'nettoyage'],
      blocks: [
        table('Que conclure ?', ['Vous voyez', 'Ce que ça veut dire', 'Action'], [
          ['« Expiré »', ['Le ', t('serveur', 'client-serveur'), ' refuse logiquement le ', t('jeton')], 'Se reconnecter ; signaler si l\'application ne renouvelle pas ses jetons'],
          ['Valide mais erreur 401', ['Mauvaise audience (', c('aud'), '), mauvais émetteur, horloge décalée, ou ', t('signature'), ' refusée'], 'Voir l\'exemple « Le jeton n\'est pas expiré mais l\'accès est refusé »'],
          ['Constat Critique', 'Faiblesse de conception de l\'application', 'Le signaler à l\'équipe de développement'],
        ]),
        ol(
          ['Cliquez sur « Effacer ».'],
          ['Si vous avez utilisé un bouton « Copier », videz l\'historique du presse-papiers (Win+V sous Windows, cliphist ou équivalent sous Linux).'],
        ),
      ],
    },
    {
      id: 'jwt-fonctionnement',
      title: 'Comment ça marche',
      summary: 'Découper, décoder, comparer les dates à l\'horloge, appliquer des règles.',
      keywords: ['base64url', 'décodage', 'algorithme'],
      blocks: [
        ol(
          ['Le ', t('jeton'), ' est découpé sur les points : 3 parties pour un jeton ', t('signé', 'signature'), ', 5 pour un ', t('JWE', 'jwe'), ' (jeton chiffré, dont seul l\'en-tête est lisible).'],
          ['Chaque partie est décodée depuis le ', t('Base64URL', 'base64url'), ', puis lue comme du ', t('JSON', 'json'), '.'],
          ['Les dates sont comparées à l\'horloge de votre ordinateur.'],
          ['Une série de règles (RFC 8725, OWASP) produit les constats.'],
        ),
        p('Tout se passe dans la page : aucun envoi. C\'est pour cela que la ', t('signature'), ' ne peut pas être vérifiée, et c\'est voulu : une page qui demanderait votre clé secrète serait bien plus dangereuse.'),
      ],
    },
  ],
};

/* ================================================================== */
/* Pare-feu ufw / nftables                                             */
/* ================================================================== */

const FIREWALL: DocChapter = {
  id: 'guide-firewall',
  title: 'Mode d\'emploi : Pare-feu ufw / nftables',
  intro: 'Décrire une règle en français dans le formulaire, obtenir la commande exacte, puis l\'appliquer soi-même sur le serveur.',
  tool: 'firewall',
  sections: [
    {
      id: 'fw-role',
      title: 'À quoi sert l\'outil',
      summary: 'Écrire des règles de pare-feu sans erreur de syntaxe ; il n\'agit sur aucune machine.',
      keywords: ['générateur', 'utilité', 'règle'],
      blocks: [
        p('Un ', t('pare-feu'), ' décide quel trafic a le droit d\'entrer sur une machine. Sous Linux, on le règle avec ', t('ufw'), ' (simple, fréquent sur Ubuntu) ou ', t('nftables'), ' (plus complet). Leur syntaxe est stricte et une faute peut couper l\'accès au ', t('serveur', 'client-serveur'), '.'),
        p('Le générateur traduit une phrase comme « autoriser l\'administration ', t('SSH', 'ssh'), ' depuis mon réseau local » en commandes exactes, et vous avertit des erreurs dangereuses.'),
        callout('info', 'Ce qu\'il ne fait pas', 'Il n\'agit sur aucune machine : il écrit du texte. Tant que vous n\'avez pas collé une commande dans le ', t('terminal', 'cli'), ' d\'un serveur, rien n\'a changé nulle part. Il ne gère pas non plus le pare-feu de Windows, qui utilise d\'autres commandes.'),
      ],
    },
    {
      id: 'fw-avant',
      title: 'Avant de commencer : quel pare-feu sur le serveur ?',
      summary: 'Identifier ufw ou nftables, et préparer une issue de secours.',
      keywords: ['ufw status', 'nft list', 'prérequis', 'sudo'],
      blocks: [
        p('Il vous faut un accès au ', t('terminal', 'cli'), ' du ', t('serveur', 'client-serveur'), ' Linux (souvent en ', t('SSH', 'ssh'), ') et le droit d\'utiliser ', t('sudo'), '. Identifiez d\'abord l\'outil en place, avec ces commandes qui ne modifient rien :'),
        code('Identifier le pare-feu en place', [
          'sudo ufw status',
          'sudo nft list ruleset',
        ].join('\n')),
        ul(
          [c('ufw status'), ' : ', c('Status: active'), ' signifie que ', t('ufw'), ' est utilisé ; ', c('inactive'), ' ou « command not found » signifie qu\'il ne l\'est pas.'],
          [c('nft list ruleset'), ' : affiche les règles ', t('nftables'), ' chargées ; une sortie vide signifie qu\'aucune règle n\'est en place.'],
        ),
        p('Règle simple pour débuter : sur Ubuntu ou Debian, utilisez ufw. N\'utilisez jamais les deux sur la même machine.'),
        callout('warning', 'Prévoir une issue de secours', 'Avant toute modification, gardez une session SSH ouverte pendant les tests et repérez la console de secours de votre hébergeur (accès à l\'écran du serveur depuis son site web) : c\'est elle qui vous sauvera si vous vous enfermez dehors.'),
      ],
    },
    {
      id: 'fw-ecran',
      title: 'L\'écran, champ par champ',
      summary: 'Le formulaire se lit comme une phrase : action, protocole, port, source.',
      keywords: ['action', 'protocole', 'port', 'source', 'commentaire'],
      blocks: [
        p('Le formulaire se lit comme une phrase : « ', b('Autoriser'), ' le trafic ', t('TCP', 'tcp'), ' vers le ', t('port'), ' ', b('22'), ', venant uniquement de ', b('192.168.1.0/24'), ' ».'),
        table('Les champs du formulaire', ['Champ', 'Question à se poser', 'Valeurs possibles'], [
          ['Action', 'Je laisse passer, je bloque en silence, ou je refuse en répondant ?', ['« Autoriser (accept) », « ', t('Bloquer (drop)', 'drop'), ' », « ', t('Refuser (reject)', 'reject'), ' »']],
          [[t('Protocole', 'protocole')], ['Le service utilise-t-il ', t('TCP', 'tcp'), ', ', t('UDP', 'udp'), ', ou les deux ?'], '« TCP », « UDP », « TCP + UDP », ou « Tous (sans port) » pour viser une machine entière'],
          ['Port(s) de destination', ['Quel service sur le ', t('serveur', 'client-serveur'), ' ? (', t('port'), ' 22 = ', t('SSH', 'ssh'), ', 443 = ', t('HTTPS', 'http'), ')'], [c('22'), ', une liste ', c('80,443'), ' ou une plage ', c('8000-8100'), ' ; vide avec « Tous »']],
          ['Source (optionnelle)', 'Qui a le droit ? Vide = tout Internet', ['Une adresse (', c('203.0.113.10'), ') ou un réseau (', c('192.168.1.0/24'), ')']],
          ['Commentaire (optionnel)', 'Comment m\'en souvenir dans six mois ?', ['Lettres, chiffres, espace et quelques signes, ', String(COMMENT_MAX_LENGTH), ' caractères maximum']],
        ]),
        p('Pour trouver le bon réseau source, calculez-le avec le ', go('cidr', 'calculateur de sous-réseaux'), '. Si vous saisissez l\'adresse d\'une machine avec un préfixe (', c('192.168.1.10/24'), '), l\'outil la convertit en réseau (', c('192.168.1.0/24'), ') et vous le signale.'),
        p('Le commentaire n\'accepte qu\'une liste fermée de caractères : un caractère refusé produit une erreur, il n\'est jamais supprimé en silence. C\'est une protection contre l\'injection de commandes dans le ', t('shell', 'cli'), '.'),
      ],
    },
    {
      id: 'fw-resultats',
      title: 'Lire les résultats : trois blocs, on n\'en utilise qu\'un',
      summary: 'ufw, commande nftables ou ligne pour /etc/nftables.conf : choisir selon le serveur.',
      keywords: ['ufw', 'nftables', 'ajout à chaud', 'nftables.conf', 'avertissements'],
      blocks: [
        p('Les trois blocs expriment la même règle dans trois « dialectes ». Choisissez selon ce que vous avez trouvé à l\'étape « Avant de commencer » :'),
        table('Quel bloc utiliser ?', ['Bloc', 'Quand l\'utiliser', 'Effet'], [
          [['« ', t('ufw'), ' »'], [t('Serveur', 'client-serveur'), ' qui utilise ufw (cas le plus simple)'], 'Immédiat et conservé au redémarrage'],
          [['« ', t('nftables'), ' : commande (ajout à chaud) »'], 'Serveur en nftables, pour tester tout de suite', ['Immédiat, mais perdu au redémarrage ; la table ', c('inet filter'), ' du socle doit déjà exister']],
          ['« nftables : règle pour /etc/nftables.conf (chain input) »', 'Serveur en nftables, pour rendre la règle permanente', ['Une ligne à coller dans le fichier, dans le bloc ', c('chain input'), ', puis à recharger']],
        ]),
        p('Au-dessus des blocs peuvent apparaître des avertissements orange. Lisez-les avant de copier :'),
        ul(
          [b('Service sensible exposé à toute source'), ' : la source est vide sur un ', t('port'), ' d\'administration ou de base de données. Restreignez-la.'],
          [b('Cette règle bloque '), t('SSH', 'ssh'), b(' pour toutes les sources'), ' : vous allez vous enfermer dehors.'],
          [b('ufw applique la première règle correspondante'), ' : pour un blocage, utilisez ', c('sudo ufw insert 1 …'), ' afin qu\'il passe avant les autorisations existantes.'],
        ),
        p('Plus bas, la rubrique « Bonnes pratiques » propose deux socles : la configuration de départ complète, à appliquer une seule fois par serveur (voir la section suivante).'),
      ],
    },
    {
      id: 'fw-appliquer',
      title: 'Appliquer, vérifier, annuler',
      summary: 'L\'ordre qui évite de s\'enfermer dehors, et comment revenir en arrière.',
      keywords: ['socle', 'enable', 'delete', 'disable', 'sauvegarde', 'restaurer'],
      blocks: [
        p(b('Pourquoi un socle ?'), ' Une règle seule ne protège rien : si tout est encore ouvert, « autoriser ', t('SSH', 'ssh'), ' » ne change rien. Le socle pose le principe « tout ce qui entre est refusé » (la ', t('politique par défaut', 'politique-defaut'), '), et vos règles ajoutent les exceptions.'),
        p('Avec ', t('ufw'), ', dans cet ordre :'),
        ol(
          ['Collez d\'abord la règle générée qui autorise ', t('SSH', 'ssh'), ' (sinon vous coupez votre propre connexion).'],
          ['Collez ensuite le « Socle ufw recommandé » ligne par ligne ; ', c('sudo ufw enable'), ' active le ', t('pare-feu'), '.'],
          ['Sans fermer votre session, ouvrez une seconde connexion SSH pour vérifier que l\'accès fonctionne encore.'],
        ),
        code('Vérifier, puis annuler si besoin (ufw)', [
          'sudo ufw status numbered',
          'sudo ufw delete 3',
          'sudo ufw disable',
        ].join('\n')),
        ul(
          [c('status numbered'), ' : liste les règles actives avec leur numéro ;'],
          [c('delete 3'), ' : supprime la règle numéro 3 (ufw demande confirmation) ;'],
          [c('disable'), ' : désactive tout le pare-feu, en dernier recours.'],
        ),
        p('Avec ', t('nftables'), ' : sauvegardez le fichier, modifiez-le, vérifiez-le, puis appliquez.'),
        code('Modifier /etc/nftables.conf sans risque', [
          'sudo cp /etc/nftables.conf /etc/nftables.conf.bak',
          'sudo nano /etc/nftables.conf',
          'sudo nft -c -f /etc/nftables.conf',
          'sudo nft -f /etc/nftables.conf',
        ].join('\n')),
        ul(
          [c('cp … .bak'), ' : copie de sauvegarde, pour revenir en arrière ;'],
          [c('nano'), ' : éditeur de texte simple ; collez la ligne générée dans le bloc ', c('chain input'), ' ;'],
          [c('nft -c -f'), ' : vérifie la syntaxe sans rien appliquer (', c('-c'), ' = check) ;'],
          [c('nft -f'), ' : applique le fichier.'],
        ),
        p('Pour annuler : ', c('sudo cp /etc/nftables.conf.bak /etc/nftables.conf'), ', puis de nouveau ', c('sudo nft -f /etc/nftables.conf'), '.'),
        callout('warning', 'Piège du socle nftables', 'Le socle contient la ligne ', c('tcp dport 22 accept'), ', qui ouvre SSH à tout le monde. Si vous ajoutez une règle plus stricte (SSH depuis votre réseau seulement), supprimez cette ligne, sinon votre restriction ne sert à rien.'),
      ],
    },
    {
      id: 'fw-fonctionnement',
      title: 'Comment ça marche',
      summary: 'Valider chaque champ, refuser plutôt que corriger, puis assembler la commande.',
      keywords: ['validation', 'injection', 'liste blanche'],
      blocks: [
        ol(
          ['Chaque champ est validé : ', t('ports', 'port'), ' entre 1 et 65535, source analysée comme une vraie ', t('adresse IPv4', 'ipv4'), ', commentaire limité à une liste blanche de caractères.'],
          ['Toute valeur invalide est refusée avec un message, jamais « nettoyée » en silence : vous savez toujours ce qui sera exécuté.'],
          ['La commande n\'est assemblée qu\'à partir de valeurs re-formatées par l\'outil : impossible d\'y glisser une seconde commande.'],
          ['Des règles de bon sens produisent les avertissements (service sensible exposé, ', t('SSH', 'ssh'), ' bloqué, ordre des règles).'],
        ),
        p('Pour approfondir les notions utilisées, cliquez sur « Approfondir les notions » en bas de ce mode d\'emploi.'),
      ],
    },
  ],
};

/* ================================================================== */
/* Encodage / Hachage                                                  */
/* ================================================================== */

const ENCODING: DocChapter = {
  id: 'guide-encoding',
  title: 'Mode d\'emploi : Encodage / Hachage',
  intro: 'Trois zones sur une même page : convertir un texte, calculer ses empreintes, vérifier un fichier téléchargé.',
  tool: 'encoding',
  sections: [
    {
      id: 'enc-role',
      title: 'À quoi sert l\'outil',
      summary: 'Décoder ce qu\'on trouve dans un journal ou une URL, et vérifier l\'intégrité d\'un fichier.',
      keywords: ['utilité', 'base64', 'empreinte', 'iso'],
      blocks: [
        ul(
          [b('Encodage et décodage'), ' : lire une chaîne ', t('Base64', 'base64'), ' trouvée dans un journal, décoder un lien plein de ', c('%3A%2F'), ', convertir en ', t('hexadécimal', 'hexadecimal'), '.'],
          [t('Empreintes du texte', 'hash'), ' : calculer le ', t('SHA-256', 'sha-256'), ' d\'un texte, par exemple pour comparer avec un résultat de cours.'],
          [b('Vérifier un fichier téléchargé'), ' : s\'assurer qu\'une image ISO (fichier d\'installation d\'un système) n\'a pas été corrompue ou modifiée.'],
        ),
        callout('info', 'Ce qu\'il ne fait pas', 'Il ne chiffre rien et ne « protège » aucune donnée : un encodage se décode par tout le monde. Il ne sert pas non plus à stocker des mots de passe (voir les fondamentaux, « Le cas des mots de passe »).'),
      ],
    },
    {
      id: 'enc-avant',
      title: 'Avant de commencer',
      summary: 'Rien à installer ; pour comparer avec le terminal, les commandes Linux et Windows.',
      keywords: ['sha256sum', 'get-filehash', 'certutil', 'windows'],
      blocks: [
        p('Aucun prérequis : tout est calculé dans le navigateur. Pour comparer avec une ', t('empreinte', 'hash'), ' calculée en ', t('ligne de commande', 'cli'), ' :'),
        code('Linux', [
          'sha256sum fichier.iso',
          'printf \'%s\' "texte" | sha256sum',
        ].join('\n')),
        code('Windows (PowerShell)', '(Get-FileHash .\\fichier.iso -Algorithm SHA256).Hash'),
        ul(
          [c('sha256sum'), ' : calcule l\'', t('empreinte', 'hash'), ' ', t('SHA-256', 'sha-256'), ' d\'un fichier ;'],
          [c('printf \'%s\''), ' : envoie le texte sans retour à la ligne final, comme l\'outil (', c('echo'), ' en ajoute un et change le résultat) ;'],
          [c('Get-FileHash … .Hash'), ' : équivalent Windows ; ', c('.Hash'), ' ne garde que l\'empreinte. Elle est en majuscules, l\'outil l\'accepte telle quelle.'],
        ),
      ],
    },
    {
      id: 'enc-ecran',
      title: 'L\'écran, zone par zone',
      summary: 'Encodage et décodage, empreintes du texte, vérification de fichier.',
      keywords: ['opération', 'format', 'fichier', 'empreinte attendue'],
      blocks: [
        table('Zone « Encodage et décodage »', ['Élément', 'Rôle'], [
          ['Champ « Entrée »', ['Le texte à convertir. Il sert aussi aux ', t('empreintes', 'hash'), ' de la zone suivante']],
          ['« Opération »', '« Encoder le texte » ou « Décoder l\'entrée »'],
          ['« Format de l\'entrée »', ['Visible seulement en mode décodage : ', t('Base64', 'base64'), ', ', t('Base64URL', 'base64url'), ', ', t('encodage URL', 'encodage-url'), ' ou ', t('hexadécimal', 'hexadecimal')]],
        ]),
        p('En mode « Encoder », les quatre formats sont calculés en même temps : pas besoin de choisir. En mode « Décoder », il faut indiquer le format de ce que vous avez collé.'),
        p(b('Zone « Empreintes du texte »'), ' : aucun réglage. Elle affiche automatiquement les empreintes ', t('SHA-256', 'sha-256'), ', SHA-384 et SHA-512 du champ « Entrée », calculées sur ses ', t('octets', 'octet'), ' ', t('UTF-8', 'utf-8'), '.'),
        table('Zone « Vérifier un fichier téléchargé »', ['Élément', 'Rôle'], [
          ['« Fichier »', ['Choisissez le fichier sur votre ordinateur (', String(MIB), ' Mio maximum). Il n\'est envoyé nulle part']],
          ['« Empreinte attendue (optionnelle) »', 'Collez l\'empreinte publiée par l\'éditeur. La ligne complète de sha256sum (empreinte suivie du nom) est acceptée'],
        ]),
      ],
    },
    {
      id: 'enc-resultats',
      title: 'Lire les résultats',
      summary: 'Blocs à copier, message « contenu binaire », verdict de correspondance.',
      keywords: ['correspondance', 'binaire', 'verdict', 'erreur'],
      blocks: [
        ul(
          [b('Encodage'), ' : un bloc par format, chacun avec un bouton « Copier ».'],
          [b('Décodage'), ' : le bloc « Résultat décodé ». Si le résultat n\'est pas du texte lisible (une image, un programme), un message bleu l\'indique et le contenu s\'affiche en ', t('hexadécimal', 'hexadecimal'), '.'],
          [b('Erreur de décodage'), ' : un message rouge signale le caractère invalide. L\'outil refuse plutôt que de deviner : une chaîne mal copiée n\'est pas « réparée » en silence.'],
          [b('Fichier'), ' : le nom, la taille, puis les trois ', t('empreintes', 'hash'), '. Avec une empreinte attendue, un verdict s\'affiche.'],
        ),
        table('Le verdict de vérification de fichier', ['Message', 'Signification', 'Action'], [
          [['« Correspondance ', t('SHA-256', 'sha-256'), ' : le fichier est identique à celui publié »'], ['Le fichier est intact, ', t('octet'), ' par octet'], 'Vous pouvez l\'utiliser (voir aussi « Intégrité n\'est pas authenticité »)'],
          ['« Aucune correspondance »', 'Fichier corrompu, modifié, ou empreinte d\'un autre fichier', 'Vérifiez que l\'empreinte correspond à la bonne version, puis supprimez et retéléchargez'],
          ['« L\'empreinte attendue doit être hexadécimale »', 'Le texte collé contient autre chose qu\'une empreinte', 'Ne collez que l\'empreinte, ou la ligne de sha256sum'],
        ]),
      ],
    },
    {
      id: 'enc-utiliser',
      title: 'Utiliser le résultat',
      summary: 'Tirer la conclusion, puis ne pas laisser traîner de secret.',
      keywords: ['secret', 'presse-papiers', 'conclusion'],
      blocks: [
        ul(
          ['Un texte décodé contient un mot de passe ou une clé ? Considérez-le comme exposé : faites-le changer (voir l\'exemple « Décoder un en-tête Authorization: Basic »).'],
          ['Un lien décodé mène vers un site inconnu ? Ne cliquez pas : signalez-le à l\'équipe sécurité.'],
          ['Une ', t('empreinte', 'hash'), ' ne correspond pas ? N\'installez pas le fichier.'],
        ),
        p('Après avoir manipulé un secret : videz le champ « Entrée » et l\'historique du presse-papiers si vous avez utilisé « Copier ».'),
      ],
    },
    {
      id: 'enc-fonctionnement',
      title: 'Comment ça marche',
      summary: 'Le texte est d\'abord converti en octets UTF-8, puis encodé ou haché.',
      keywords: ['web crypto', 'utf-8', 'calcul'],
      blocks: [
        ol(
          ['Le texte est converti en ', t('octets', 'octet'), ' ', t('UTF-8', 'utf-8'), ' (« é » devient 2 octets).'],
          ['Encoder, c\'est réécrire ces octets avec un autre alphabet ; décoder, c\'est l\'inverse, avec un contrôle strict de chaque caractère.'],
          ['Les ', t('empreintes', 'hash'), ' sont calculées par Web Crypto, le module cryptographique intégré au navigateur, et non par du code maison.'],
          ['Un fichier est lu entièrement en mémoire par le navigateur, d\'où la limite de taille.'],
        ),
        p('Pour approfondir les notions utilisées, cliquez sur « Approfondir les notions » en bas de ce mode d\'emploi.'),
      ],
    },
  ],
};

/* ================================================================== */
/* En-têtes HTTP                                                       */
/* ================================================================== */

const HEADERS: DocChapter = {
  id: 'guide-headers',
  title: 'Mode d\'emploi : En-têtes HTTP',
  intro: 'Deux outils sur une page : le générateur écrit une configuration, l\'analyseur contrôle celle d\'un site existant.',
  tool: 'headers',
  sections: [
    {
      id: 'hdr-role',
      title: 'À quoi sert l\'outil',
      summary: 'Produire de bons en-têtes de sécurité, puis vérifier qu\'ils sont réellement envoyés.',
      keywords: ['utilité', 'générateur', 'analyseur', 'audit'],
      blocks: [
        p('Les ', t('en-têtes de sécurité', 'en-tete'), ' sont des consignes que le ', t('serveur', 'client-serveur'), ' web envoie au navigateur avec chaque page (par exemple « n\'exécute que mes propres scripts »). Ils sont invisibles à l\'écran et souvent oubliés.'),
        ul(
          [b('Le générateur'), ' écrit la configuration à copier dans votre hébergement (Vercel ou ', t('Nginx', 'nginx'), ').'],
          [b('L\'analyseur'), ' lit les en-têtes réellement envoyés par un site et signale ce qui manque ou est dangereux.'],
        ),
        callout('info', 'Ce qu\'il ne fait pas', 'L\'analyseur n\'interroge aucun site : la page n\'a pas le droit d\'émettre la moindre requête. C\'est vous qui récupérez les en-têtes avec curl, puis les collez.'),
      ],
    },
    {
      id: 'hdr-avant',
      title: 'Avant de commencer : récupérer les en-têtes avec curl',
      summary: 'Linux, macOS et Windows ; le piège de PowerShell et du proxy d\'entreprise.',
      keywords: ['curl', 'windows', 'powershell', 'curl.exe', 'proxy', 'sso'],
      blocks: [
        p('curl est un programme en ', t('ligne de commande', 'cli'), ' qui envoie une requête ', t('HTTP', 'http'), ' et affiche la réponse. Il est installé d\'origine sur Linux, macOS et Windows 10 ou plus récent.'),
        code('Linux et macOS', 'curl -sIL https://example.org'),
        code('Windows (PowerShell)', 'curl.exe -sIL https://example.org'),
        ul(
          [c('-s'), ' : silencieux, sans barre de progression ;'],
          [c('-I'), ' : requête ', t('HEAD', 'methode-http'), ', qui ne demande que les en-têtes ;'],
          [c('-L'), ' : suit les redirections (par exemple de http:// vers https://).'],
        ),
        callout('warning', 'Sous Windows : écrire curl.exe', 'Dans Windows PowerShell, « curl » est un alias d\'une autre commande (Invoke-WebRequest), qui refuse les options comme ', c('-sIL'), ' (« Impossible de trouver un paramètre correspondant au nom sIL »). Écrire ', c('curl.exe'), ' appelle le vrai programme. Dans cmd.exe ou PowerShell 7, ', c('curl'), ' fonctionne directement.'),
        callout('warning', 'La commande ne répond pas ?', 'Ajoutez ', c('-S'), ' pour voir l\'erreur (', c('curl.exe -sSIL --max-time 15 …'), '). Sur un réseau d\'entreprise, curl ne passe pas toujours par le proxy (intermédiaire obligatoire pour sortir sur Internet) configuré dans Windows : la connexion attend alors jusqu\'à expiration. Demandez l\'adresse du proxy à votre service informatique plutôt que de chercher à le contourner.'),
        callout('info', 'Site protégé par une connexion', 'Si le site exige une connexion (par exemple un déploiement de prévisualisation protégé par le SSO de Vercel, connexion unique de l\'hébergeur), curl reçoit la page de connexion et vous analysez ses en-têtes, pas ceux de l\'application. Testez plutôt la version publique, ou la version locale.'),
      ],
    },
    {
      id: 'hdr-ecran',
      title: 'L\'écran, champ par champ',
      summary: 'Générateur : profil, origines, deux cases. Analyseur : une zone de texte.',
      keywords: ['profil', 'connect-src', 'preload', 'trusted types'],
      blocks: [
        table('Zone « Générateur »', ['Élément', 'Question à se poser'], [
          ['« Profil d\'application »', ['Mon site est-il « Site statique » (pages simples), « Application monopage (', t('SPA', 'spa'), ') » ou « ', t('API', 'api'), ' ', t('JSON', 'json'), ' » ?']],
          ['« Origines autorisées (connect-src) »', ['Visible pour une SPA : à quels ', t('serveurs', 'client-serveur'), ' mon JavaScript envoie-t-il des données ? Format ', c('https://api.example.org'), ', sans chemin']],
          [['Case « ', t('HSTS', 'hsts'), ' preload »'], ['Ai-je la maîtrise totale du domaine et de tous ses sous-domaines en ', t('HTTPS', 'http'), ' ? Sinon, laisser décoché']],
          [['Case « Imposer ', t('Trusted Types', 'trusted-types'), ' »'], 'Mon code construit-il toutes ses pages sans assembler de HTML en texte ? Si oui, cocher'],
        ]),
        table('Zone « Analyseur »', ['Élément', 'Rôle'], [
          ['Commande curl et bouton « Copier »', ['La commande à lancer dans votre ', t('terminal', 'cli')]],
          [['Champ « ', t('En-têtes de réponse', 'en-tete'), ' bruts »'], 'Collez toute la sortie de curl. Il est pré-rempli avec un exemple volontairement mal configuré, pour voir à quoi ressemble un mauvais résultat'],
        ]),
      ],
    },
    {
      id: 'hdr-resultats',
      title: 'Lire les résultats',
      summary: 'Les deux blocs du générateur ; le bilan, le contexte et les constats de l\'analyseur.',
      keywords: ['constats', 'critique', 'vercel.json', 'nginx'],
      blocks: [
        p(b('Générateur'), ' : deux blocs, ', c('vercel.json'), ' et « ', t('Nginx', 'nginx'), ' (bloc server ', t('HTTPS', 'http'), ') ». Comme pour le ', t('pare-feu'), ', on n\'en utilise qu\'un, selon l\'hébergement. Les messages bleus expliquent les choix faits pour votre profil.'),
        p(b('Analyseur'), ', de haut en bas :'),
        ol(
          ['Le bilan : nombre de constats Critique, Attention, Info et Conforme.'],
          ['Le contexte : la réponse analysée (', c('HTTP/2 200'), '…), le nombre de redirections détectées (seule la dernière réponse compte), les lignes ignorées.'],
          ['Les constats, du plus grave au moins grave, chacun avec l\'en-tête concerné et une explication.'],
        ),
        p('Priorités habituelles : une ', t('CSP', 'csp'), ' absente ou permissive, puis ', t('HSTS', 'hsts'), ' absent, puis les ', t('cookies', 'cookie'), ' sans protection. Les valeurs des cookies ne sont jamais affichées, seulement leur nom.'),
      ],
    },
    {
      id: 'hdr-appliquer',
      title: 'Appliquer, vérifier, annuler',
      summary: 'Sauvegarder, coller, tester la syntaxe, recharger, puis contrôler avec l\'analyseur.',
      keywords: ['nginx -t', 'reload', 'sauvegarde', 'vercel'],
      blocks: [
        p('Avec ', t('Nginx', 'nginx'), ' :'),
        code('Modifier la configuration Nginx sans risque', [
          'sudo cp /etc/nginx/sites-available/site.conf /etc/nginx/sites-available/site.conf.bak',
          'sudo nano /etc/nginx/sites-available/site.conf',
          'sudo nginx -t && sudo systemctl reload nginx',
        ].join('\n')),
        ul(
          [c('cp … .bak'), ' : sauvegarde du fichier avant modification ;'],
          [c('nano'), ' : collez le bloc généré dans le bloc ', c('server'), ' qui écoute en ', t('HTTPS', 'http'), ' ;'],
          [c('nginx -t'), ' : vérifie la configuration ; ', c('&&'), ' ne recharge que si le test réussit ; ', c('reload'), ' applique sans couper les visiteurs.'],
        ),
        p('Pour annuler : recopiez le fichier ', c('.bak'), ' à sa place, puis relancez la dernière commande.'),
        p(b('Avec Vercel'), ' : fusionnez le bloc dans la clé ', c('headers'), ' du fichier ', c('vercel.json'), ' de votre projet (sans écraser une configuration existante), puis déployez. Pour annuler : revenez à la version précédente du fichier avec Git (logiciel de gestion de versions).'),
        p(b('Vérifier'), ' : relancez curl et collez la nouvelle sortie dans l\'analyseur. Les constats corrigés doivent avoir disparu.'),
        callout('warning', 'Tester avant d\'imposer', 'Une ', t('CSP', 'csp'), ' trop stricte peut casser un site (scripts bloqués). Testez sur une version de prévisualisation et regardez la console des ', t('outils de développement (F12)', 'f12'), ' avant de passer en production.'),
      ],
    },
    {
      id: 'hdr-fonctionnement',
      title: 'Comment ça marche',
      summary: 'Le générateur assemble des valeurs sûres ; l\'analyseur lit le texte ligne par ligne.',
      keywords: ['analyse', 'règles', 'validation'],
      blocks: [
        ul(
          [b('Générateur'), ' : part d\'une base stricte adaptée au profil, n\'y ajoute que des origines validées par une expression très stricte (', t('https', 'http'), ' ou wss, pas de chemin, pas de joker), puis l\'écrit au format Vercel et au format ', t('Nginx', 'nginx'), '.'],
          [b('Analyseur'), ' : découpe le texte collé en réponses (une par redirection), garde la dernière, lit chaque ligne « Nom: valeur », puis applique des règles inspirées de l\'OWASP et de l\'ANSSI.'],
        ),
        p('Le générateur et l\'analyseur sont testés l\'un contre l\'autre : une configuration produite par le générateur ne doit déclencher aucune alerte de l\'analyseur. Pour approfondir le rôle de chaque en-tête, cliquez sur « Approfondir les notions » en bas de ce mode d\'emploi.'),
      ],
    },
  ],
};

/** Même ordre que la barre latérale. */
export const GUIDES: readonly DocChapter[] = [
  CIDR, FIREWALL, HEADERS, CHMOD_GUIDE, LVM_GUIDE, REGEX_GUIDE, DIFF_GUIDE, JWT, ENCODING, SSH_GUIDE, SECRETS_GUIDE,
];
