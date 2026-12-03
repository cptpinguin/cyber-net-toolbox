/**
 * Rubrique 1 (prise en main) et rubrique 2 (fondamentaux, un chapitre par outil).
 *
 * Les valeurs techniques sont importées du code (socle ufw, CSP de
 * vercel.json, limites) : la documentation ne peut pas dériver de l'application.
 * Rédaction : éviter les motifs refusés par scripts/check-unsafe-sinks.mjs
 * (nom d'API réseau suivi d'une parenthèse, affectation de HTML brut, etc.).
 */
import vercelConfig from '../../vercel.json' with { type: 'json' };
import { TOP_ROW_LABELS } from '../app/shortcuts';
import { UFW_BASELINE } from '../tools/firewall/firewall';
import { DIFF, LVM, PERMISSIONS, REGEX, SECRETS, SSH } from './basics-admin';
import { b, c, callout, code, go, k, ol, p, t, table, ul } from './build';
import type { DocChapter } from './model';

const CSP = vercelConfig.headers
  .find((rule) => rule.source === '/(.*)')
  ?.headers.find((header) => header.key === 'Content-Security-Policy')?.value ?? '';

/* ================================================================== */
/* Rubrique 1 : prise en main et philosophie                           */
/* ================================================================== */

export const START: DocChapter = {
  id: 'prise-en-main',
  title: 'Prise en main et philosophie de l\'outil',
  intro: 'Pourquoi cette boîte à outils existe, comment vérifier qu\'elle tient ses promesses, et comment s\'en servir efficacement.',
  sections: [
    {
      id: 'pourquoi',
      title: 'Pourquoi cet outil existe',
      summary: 'Coller une donnée technique dans un site public revient à la confier à un inconnu.',
      keywords: ['confidentialité', 'vie privée', 'site public', 'local'],
      blocks: [
        p('Coller un ', t('jeton'), ' d\'', t('authentification'), ', un plan d\'adressage ou la configuration d\'un ', t('serveur', 'client-serveur'), ' dans un site public « pratique », c\'est les confier à un tiers : ils peuvent être journalisés, analysés par des outils de mesure d\'audience, conservés sans limite. Un jeton encore valide permet même à l\'exploitant du site d\'agir à votre place.'),
        p('Cyber-Net Toolbox fait tous ses calculs dans votre navigateur, en JavaScript (le langage de programmation exécuté par les pages web). Une fois la page chargée, rien de ce que vous saisissez ne la quitte : aucun envoi, aucune statistique, aucun script ni aucune police venant d\'un autre site.'),
        table('Site public en ligne ou Cyber-Net Toolbox', ['Question', 'Site public en ligne', 'Cyber-Net Toolbox'], [
          ['Où le calcul a-t-il lieu ?', 'Sur le serveur du site', 'Dans votre navigateur'],
          ['Qui voit vos données ?', 'L\'exploitant, ses prestataires, ses journaux', 'Personne d\'autre que vous'],
          ['Peut-on le vérifier ?', 'Non : le serveur est une boîte noire', 'Oui : onglet Réseau et politique de sécurité, voir la section suivante'],
        ]),
        callout('ok', 'Le principe', 'Ne croyez pas une promesse de confidentialité sur parole, même celle-ci : vérifiez-la. La section suivante explique comment.'),
      ],
    },
    {
      id: 'verifier',
      title: 'Vérifier soi-même que rien ne sort',
      summary: 'L\'onglet Réseau du navigateur et la politique de sécurité de la page le prouvent.',
      keywords: ['onglet réseau', 'network', 'preuve', 'audit'],
      blocks: [
        ol(
          ['Ouvrez les ', t('outils de développement (F12)', 'f12'), ' et choisissez l\'onglet Réseau (Network).'],
          ['Cochez « Conserver le journal » (Preserve log), puis videz la liste avec l\'icône de corbeille.'],
          ['Utilisez les outils : collez un ', t('jeton'), ', calculez un ', t('sous-réseau', 'sous-reseau'), ', choisissez un fichier à ', t('hacher', 'hash'), '.'],
          ['Constatez qu\'aucune nouvelle ligne n\'apparaît. Les seules requêtes visibles au rechargement sont celles du chargement initial (page, script, feuille de style, icône), toutes vers le même site.'],
        ),
        p('La garantie technique est la ', t('CSP', 'csp'), ' envoyée par le ', t('serveur', 'client-serveur'), ' avec la page. Elle contient ', c('connect-src \'none\''), ' : le navigateur refuse toute connexion lancée par la page (requêtes en arrière-plan, WebSockets, etc.). Vous pouvez la lire vous-même :'),
        code('Lire la politique de sécurité du site', 'curl -sI https://adresse-du-site.example | grep -i content-security-policy'),
        code('Même commande sous Windows (PowerShell)', 'curl.exe -sI https://adresse-du-site.example | Select-String -Pattern content-security-policy'),
        p(c('grep -i'), ' (Linux) et ', c('Select-String'), ' (PowerShell) ne gardent que les lignes qui contiennent le mot cherché, sans tenir compte des majuscules. Sous PowerShell, écrivez ', c('curl.exe'), ' : « curl » seul y désigne une autre commande.'),
        callout('info', 'Déploiement protégé par une connexion', 'Si le site demande une connexion (par exemple le SSO de Vercel, connexion unique de l\'hébergeur), curl reçoit la page de connexion et non l\'application. Regardez alors l\'onglet Réseau du navigateur connecté, ou servez l\'application localement avec ', c('npm run preview'), ', qui envoie les mêmes en-têtes que la production.'),
        p('Mieux : collez toute la sortie de ', c('curl -sI'), ' dans l\'', go('headers', 'analyseur d\'en-têtes'), ' de cette application. Elle s\'audite elle-même.'),
        callout('info', 'Messages rouges dans la console', 'Sur les déploiements de prévisualisation, l\'hébergeur Vercel injecte une barre d\'outils que la politique de sécurité bloque : ces erreurs dans l\'onglet Console sont attendues et prouvent justement que la politique fonctionne.'),
        p('Deux barrières supplémentaires : ', t('Trusted Types', 'trusted-types'), ' interdit au navigateur d\'interpréter une chaîne de caractères comme du HTML (le langage de description des pages), et un contrôle automatique refuse, avant chaque publication, tout code capable d\'émettre une requête ou d\'injecter du HTML.'),
      ],
    },
    {
      id: 'limites',
      title: 'Ce que l\'outil ne fait pas',
      summary: 'Des limites assumées, à connaître pour ne pas surinterpréter un résultat.',
      keywords: ['limites', 'hors ligne', 'ipv6'],
      blocks: [
        ul(
          ['Il ne vérifie pas la ', t('signature'), ' d\'un ', t('JWT', 'jwt'), ' : il faudrait la clé secrète du ', t('serveur', 'client-serveur'), '. Un ', t('jeton'), ' « décodé » n\'est pas un jeton « valide ».'],
          ['Il ne traite que les ', t('adresses IPv4', 'ipv4'), '. IPv6 (le successeur d\'IPv4, avec des adresses de 128 ', t('bits', 'bit'), ') n\'est pas pris en charge.'],
          ['Il ne découpe pas automatiquement un réseau en ', t('sous-réseaux', 'sous-reseau'), ' : on calcule un sous-réseau à la fois (voir l\'exemple « Découper un /24 en quatre /26 »).'],
          ['L\'analyseur d\'en-têtes n\'interroge aucun site : il analyse le texte que vous collez, obtenu avec ', c('curl'), ' en ', t('ligne de commande', 'cli'), '.'],
          ['Ce n\'est pas une application hors ligne : il n\'y a pas de service worker (programme qui garde un site en cache pour fonctionner sans réseau). La page chargée fonctionne sans réseau, mais un rechargement a besoin de la connexion.'],
          ['Il n\'applique rien sur vos machines : les commandes générées (', t('pare-feu'), ', ', t('chmod'), ', ', t('LVM', 'lvm'), ', configuration ', t('SSH', 'ssh'), ') sont à relire, puis à exécuter vous-même avec ', t('sudo'), '.'],
          ['Il ne remplace pas un coffre-fort de mots de passe : un secret généré n\'est conservé nulle part, il disparaît au rechargement de la page.'],
        ),
      ],
    },
    {
      id: 'hors-csp',
      title: 'Ce contre quoi la politique de sécurité ne protège pas',
      summary: 'Extensions du navigateur, historique du presse-papiers et données d\'entreprise.',
      keywords: ['extensions', 'presse-papiers', 'cliphist', 'entreprise'],
      blocks: [
        p('La ', t('CSP', 'csp'), ' empêche la page d\'envoyer des données. Elle ne protège pas de ce qui se passe autour de la page :'),
        ul(
          [b('Extensions du navigateur'), ' : une extension autorisée à « lire et modifier les données des sites » voit tout ce que vous tapez. Utilisez un profil de navigateur sans extension pour manipuler des secrets.'],
          [b('Historique du presse-papiers'), ' : les boutons « Copier » placent le texte dans le presse-papiers. Un gestionnaire d\'historique (cliphist sous Hyprland et Wayland, Klipper sous KDE, Win+V sous Windows) le conserve. Videz-le après avoir copié un secret.'],
          [b('Écran'), ' : partage d\'écran, captures, regard par-dessus l\'épaule. Rien n\'est masqué à l\'affichage.'],
        ),
        callout('danger', 'Données d\'entreprise', 'Même traités localement, un ', t('jeton'), ' de production valide, un plan d\'adressage interne ou la configuration d\'un ', t('serveur', 'client-serveur'), ' de votre employeur restent des données sensibles. Ne les manipulez que sur un poste maîtrisé, conformément à la politique de sécurité de votre entreprise, et jamais dans un support de cours, un ticket public ou un outil en ligne.'),
      ],
    },
    {
      id: 'raccourcis',
      title: 'Raccourcis clavier',
      summary: 'Naviguer entre les douze modules sans souris, y compris sur un clavier AZERTY.',
      keywords: ['clavier', 'raccourci', 'azerty', 'touche'],
      blocks: [
        table('Raccourcis disponibles', ['Touche', 'Action', 'Remarque'], [
          [[k(TOP_ROW_LABELS[0]!), ' à ', k(TOP_ROW_LABELS[9]!), ', puis ', k(TOP_ROW_LABELS[10]!), ' et ', k(TOP_ROW_LABELS[11]!)], 'Ouvrir le module correspondant, dans l\'ordre de la barre latérale', 'Les douze touches de la rangée du haut ; la touche est affichée à droite de chaque nom'],
          [[k(TOP_ROW_LABELS[11]!)], 'Ouvrir cette documentation', 'Dernière entrée de la navigation'],
          [[k('?')], 'Ouvrir cette documentation', 'Maj + virgule en AZERTY, Maj + barre oblique en QWERTY'],
          [[k('/')], 'Placer le curseur dans le premier champ de l\'outil actif (ici, la recherche)', 'Maj + deux-points en AZERTY'],
          [[k('b')], 'Replier ou déplier la barre latérale', 'Plus de place pour les résultats'],
          [[k('s')], ['Activer ou quitter l\'', t('écran scindé', 'split-view')], 'Deux outils côte à côte'],
          [[k('Échap')], 'Quitter le champ en cours', 'Les raccourcis redeviennent actifs'],
        ]),
        p('Les raccourcis sont ignorés pendant la saisie : taper « 6 » dans un champ de ', t('port'), ' ne change pas d\'outil. Ils n\'utilisent ni Ctrl ni Alt, car Alt + chiffre change d\'onglet dans Firefox et Chromium sous Linux, et Ctrl + S enregistre la page.'),
        p('Pourquoi « touche physique » ? Sur un clavier AZERTY, la touche « 1 » produit « & » sans Maj. L\'application lit donc l\'identifiant de la touche (', c('event.code'), ') plutôt que le caractère produit. Les deux touches situées à droite du 0 portent « ) » et « = » en AZERTY, « - » et « = » en QWERTY : elles ouvrent les onzième et douzième modules. Le pavé numérique fonctionne aussi pour les dix premiers.'),
      ],
    },
    {
      id: 'espace-de-travail',
      title: 'Espace de travail : barre latérale et écran scindé',
      summary: 'Replier la navigation, afficher deux outils côte à côte et lire l\'aide à côté de l\'outil.',
      keywords: ['split', 'split view', 'deux panneaux', 'barre latérale', 'replier', 'côte à côte', 'redimensionner', 'séparateur'],
      blocks: [
        p('L\'interface est conçue pour un poste de travail à grand écran, ouvert à côté d\'un ', t('terminal', 'cli'), ' : on prépare une commande ici, on la colle là-bas.'),
        ul(
          [b('Barre latérale'), ' : les douze modules y sont rangés en quatre catégories (Réseau, Système & Linux, Sécurité & Crypto, Documentation). Le bouton « « » en haut, ou la touche ', k('b'), ', la replie : il ne reste que les abréviations (', c('IP'), ', ', c('FW'), ', ', c('CH'), '…), et le nom complet apparaît en infobulle au survol.'],
          [t('Écran scindé', 'split-view'), ' : deux outils côte à côte, par exemple le calculateur de ', t('sous-réseaux', 'sous-reseau'), ' à gauche et le générateur de règles à droite, ou un outil et son mode d\'emploi.'],
        ),
        ol(
          ['Cliquez sur « Mode Split (2 panneaux) » dans la barre du haut, ou appuyez sur ', k('s'), '. L\'outil courant reste à gauche ; la documentation s\'ouvre à droite.'],
          ['Choisissez l\'outil de chaque panneau dans son menu déroulant. Choisir dans un panneau l\'outil déjà affiché dans l\'autre ÉCHANGE les deux panneaux : un outil n\'est jamais ouvert deux fois.'],
          ['« Inverser gauche / droite » (⇄) échange les panneaux sans perdre ce que vous avez saisi.'],
          ['Faites glisser le séparateur central pour répartir la largeur, de 25 à 75 %. Un double-clic ou le bouton « 50 / 50 » rétablit des parts égales. Au clavier : touche Tab jusqu\'au séparateur, puis flèches gauche et droite, Origine et Fin.'],
          ['Le bouton « × » d\'un panneau le ferme : l\'autre outil reste seul à l\'écran.'],
        ),
        callout('info', 'Aide synchronisée', 'En mode Split, le bouton « Aide sur cet outil » ouvre le mode d\'emploi dans l\'AUTRE panneau : vous lisez la notice à côté de l\'écran qu\'elle décrit, sans rien perdre de votre saisie.'),
        p('L\'adresse de la page (', c('#/cidr'), ') suit toujours le panneau de gauche. La disposition (barre repliée, écran scindé, largeur) est mémorisée pour l\'onglet en cours dans le sessionStorage (stockage du navigateur effacé à la fermeture de l\'onglet) : il ne contient que des noms d\'outils, jamais vos saisies.'),
      ],
    },
    {
      id: 'lire-la-doc',
      title: 'Comment utiliser cette documentation',
      summary: 'Renvois vers le glossaire, aide contextuelle, recherche et références.',
      keywords: ['aide', 'mode d\'emploi', 'références', 'owasp', 'anssi'],
      blocks: [
        ul(
          ['Les mots soulignés en pointillés ouvrent leur définition dans le glossaire, par exemple ', t('pare-feu'), '.'],
          ['Les liens « Ouvrir l\'outil » ramènent à l\'outil concerné, par exemple le ', go('cidr', 'calculateur de sous-réseaux'), '.'],
          ['Le bouton « Aide sur cet outil », en haut de chaque outil, ouvre directement son mode d\'emploi ; en ', t('écran scindé', 'split-view'), ', il l\'ouvre dans l\'autre panneau.'],
          ['Cinq onglets : « Prise en main » (cette page), « Fondamentaux » (les notions, un chapitre par outil), « Modes d\'emploi » (la notice de chaque écran, champ par champ), « Exemples » (cas concrets résolus) et « Glossaire ».'],
          ['La recherche est instantanée, insensible aux accents et à la casse : « reseau » trouve « Réseau ».'],
        ),
        p('Les textes citent des RFC (documents officiels numérotés qui définissent les standards d\'Internet), des fiches de l\'OWASP (fondation qui publie des guides de sécurité des applications web) et des guides de l\'ANSSI (Agence nationale de la sécurité des systèmes d\'information). Aucun lien externe n\'est cliquable : c\'est volontaire, la page ne peut naviguer vers aucun autre site. Recopiez la référence dans votre moteur de recherche.'),
      ],
    },
  ],
};

/* ================================================================== */
/* Rubrique 2 : fondamentaux                                           */
/* ================================================================== */

const RESEAU: DocChapter = {
  id: 'reseau-ip',
  title: 'Réseau et adresses IP',
  intro: 'Du bit au sous-réseau : tout ce qu\'il faut pour lire les résultats du calculateur CIDR.',
  tool: 'cidr',
  sections: [
    {
      id: 'bits-octets',
      title: 'Bit, octet et binaire',
      summary: 'Pourquoi chaque nombre d\'une adresse IP va de 0 à 255.',
      keywords: ['conversion', 'puissance de 2', 'base 2'],
      blocks: [
        p('Un ordinateur ne connaît que deux états, notés 1 et 0. Cette unité est le ', t('bit'), '. On compte alors en ', t('binaire'), ' (base 2) : chaque position vaut le double de celle de droite.'),
        table('Valeur de chaque position (8 bits)', ['Position', '8e', '7e', '6e', '5e', '4e', '3e', '2e', '1re'], [
          ['Valeur', '128', '64', '32', '16', '8', '4', '2', '1'],
          ['192 en binaire', '1', '1', '0', '0', '0', '0', '0', '0'],
          ['168 en binaire', '1', '0', '1', '0', '1', '0', '0', '0'],
        ]),
        p('Un ', t('octet'), ' regroupe 8 bits. Tous à 1, ils valent 128 + 64 + 32 + 16 + 8 + 4 + 2 + 1 = 255 ; tous à 0, ils valent 0. Un octet prend donc 256 valeurs, de 0 à 255 : voilà pourquoi chaque nombre d\'une ', t('adresse IP', 'ipv4'), ' ne dépasse jamais 255.'),
        callout('info', 'Méthode de conversion', 'Pour 168 : on retire les puissances de 2 de la plus grande à la plus petite. 168 − 128 = 40 (1) ; 64 ne rentre pas (0) ; 40 − 32 = 8 (1) ; 16 ne rentre pas (0) ; 8 − 8 = 0 (1) ; puis 0, 0, 0. Résultat : ', c('10101000'), '.'),
      ],
    },
    {
      id: 'adresse-ipv4',
      title: 'L\'adresse IPv4',
      summary: '32 bits découpés en 4 octets, une partie réseau et une partie hôte.',
      keywords: ['décimale pointée', 'adresse ip'],
      blocks: [
        p('Une ', t('adresse IPv4', 'ipv4'), ' est un nombre de 32 ', t('bits', 'bit'), '. Pour le lire, on le coupe en 4 ', t('octets', 'octet'), ' écrits en décimal et séparés par des points : c\'est la notation « décimale pointée ».'),
        code('La même adresse sous trois formes', [
          'Décimale pointée : 192.168.1.10',
          'Binaire          : 11000000.10101000.00000001.00001010',
          'Entier 32 bits   : 3232235786',
        ].join('\n')),
        p('2³² donne environ 4,3 milliards d\'adresses, trop peu pour la planète. D\'où les ', t('adresses privées', 'rfc-1918'), ' partagées derrière du ', t('NAT', 'nat'), ', puis IPv6 (successeur d\'IPv4, avec des adresses de 128 bits).'),
        p('Chaque adresse a deux parties : la partie réseau (le nom de la rue) et la partie ', t('hôte', 'hote'), ' (le numéro de la maison). Le ', t('masque de sous-réseau', 'masque'), ' indique où passe la frontière.'),
        callout('warning', 'Zéros non significatifs', 'Le calculateur refuse ', c('010.0.0.1'), ' : certains outils lisent 010 en octal (base 8, soit 8), d\'autres en décimal (10). Cette ambiguïté a déjà servi à contourner des filtres d\'adresses.'),
      ],
    },
    {
      id: 'masque',
      title: 'Le masque de sous-réseau',
      summary: 'Un ET logique bit à bit sépare la partie réseau de la partie hôte.',
      keywords: ['et logique', 'and', 'netmask', 'contigu'],
      blocks: [
        p('Le ', t('masque de sous-réseau', 'masque'), ' est un second nombre de 32 ', t('bits', 'bit'), ' posé sur l\'adresse : ses bits à 1 recouvrent la partie réseau, ses bits à 0 la partie ', t('hôte', 'hote'), '.'),
        p('Pour trouver l\'', t('adresse réseau', 'adresse-reseau'), ', la machine fait un ET logique bit à bit : 1 ET 1 donne 1, toutes les autres combinaisons donnent 0. Les bits hôte sont ainsi remis à zéro.'),
        code('ET logique entre 192.168.1.10 et 255.255.255.0', [
          'Adresse  11000000.10101000.00000001.00001010   192.168.1.10',
          'Masque   11111111.11111111.11111111.00000000   255.255.255.0',
          'ET       11000000.10101000.00000001.00000000   192.168.1.0  (réseau)',
        ].join('\n')),
        p('Règle de validité : les 1 doivent être contigus, en partant de la gauche. ', c('255.255.0.255'), ' est invalide ; le calculateur le refuse et signale s\'il s\'agit en réalité d\'un ', t('wildcard mask', 'wildcard'), '.'),
        p('Dans le ', go('cidr', 'calculateur'), ', la section « Représentation ', t('binaire'), ' » colore différemment les bits réseau et les bits hôte : c\'est exactement cette frontière.'),
      ],
    },
    {
      id: 'notation-cidr',
      title: 'La notation CIDR (/24)',
      summary: 'Compter les bits à 1 du masque : 255.255.255.0 s\'écrit /24.',
      keywords: ['préfixe', 'slash', 'classes'],
      blocks: [
        p('Écrire ', c('255.255.255.0'), ' est long. La notation ', t('CIDR', 'cidr'), ' compte simplement les ', t('bits', 'bit'), ' à 1 du ', t('masque', 'masque'), ' : 24 bits à 1 s\'écrivent ', c('/24'), '. ', c('192.168.1.0/24'), ' se lit « le réseau 192.168.1.0, dont les 24 premiers bits sont fixes ».'),
        p('Un ', c('/n'), ' laisse 32 − n bits pour les ', t('hôtes', 'hote'), ', soit 2^(32 − n) adresses. Chaque bit de préfixe en plus divise le réseau par deux.'),
        table('Préfixes courants', ['Préfixe', 'Masque', 'Adresses', 'Hôtes utilisables', 'Usage typique'], [
          [[c('/8')], [c('255.0.0.0')], '16 777 216', '16 777 214', 'Très grand réseau privé (10.0.0.0/8)'],
          [[c('/16')], [c('255.255.0.0')], '65 536', '65 534', 'Site ou campus'],
          [[c('/24')], [c('255.255.255.0')], '256', '254', 'Réseau local classique'],
          [[c('/26')], [c('255.255.255.192')], '64', '62', 'Service ou VLAN (réseau local virtuel) moyen'],
          [[c('/30')], [c('255.255.255.252')], '4', '2', 'Ancienne liaison point à point'],
          [[c('/31')], [c('255.255.255.254')], '2', '2', 'Liaison point à point (RFC 3021)'],
          [[c('/32')], [c('255.255.255.255')], '1', '1', 'Une seule machine (route hôte)'],
        ]),
        callout('info', 'Les classes A, B et C', 'Avant 1993, la taille d\'un réseau dépendait de son premier ', t('octet'), ' : classe A = /8, B = /16, C = /24. CIDR (RFC 4632) a supprimé ce découpage rigide. Le calculateur affiche encore la « classe historique », souvent demandée en cours, mais elle n\'a plus aucun effet technique.'),
      ],
    },
    {
      id: 'reseau-broadcast',
      title: 'Adresse réseau, broadcast et plage utilisable',
      summary: 'Les deux adresses réservées de chaque sous-réseau et les cas /31 et /32.',
      keywords: ['plage', 'premier hôte', 'dernier hôte', '2^n - 2'],
      blocks: [
        p('Dans ', c('192.168.1.0/24'), ', deux adresses sont réservées :'),
        ul(
          ['l\'', t('adresse réseau', 'adresse-reseau'), ' : tous les ', t('bits', 'bit'), ' « ', t('hôte', 'hote'), ' » à 0, soit ', c('192.168.1.0'), '. Elle désigne le réseau ;'],
          ['l\'adresse de ', t('broadcast'), ' : tous les bits hôte à 1, soit ', c('192.168.1.255'), '. Un message envoyé là est reçu par toutes les machines du réseau ;'],
          ['entre les deux, la plage utilisable : ', c('.1'), ' à ', c('.254'), ', soit 256 − 2 = 254 machines.'],
        ),
        callout('info', 'Cas particuliers /31 et /32', 'Un ', c('/31'), ' ne compte que 2 adresses : la RFC 3021 autorise à utiliser les deux sur une liaison entre deux routeurs, sans adresse réseau ni broadcast. Un ', c('/32'), ' désigne une machine unique, par exemple dans une règle de ', t('pare-feu'), '. Le calculateur gère ces deux cas.'),
        p('Si vous saisissez l\'adresse d\'une machine (', c('192.168.1.10/24'), ') au lieu de celle du réseau, l\'outil affiche « L\'adresse saisie n\'est pas l\'adresse réseau ». Ce n\'est pas une erreur : il rappelle que le réseau s\'écrit ', c('192.168.1.0/24'), '.'),
      ],
    },
    {
      id: 'wildcard',
      title: 'Le wildcard mask (masque inverse)',
      summary: 'L\'inverse du masque, utilisé dans les ACL Cisco et OSPF.',
      keywords: ['cisco', 'ospf', 'inverse'],
      blocks: [
        p('Le ', t('wildcard mask', 'wildcard'), ' est l\'inverse du ', t('masque de sous-réseau', 'masque'), ' : chaque 1 devient 0 et inversement. Pour un ', c('/24'), ' : masque ', c('255.255.255.0'), ', wildcard ', c('0.0.0.255'), '. Calcul rapide : 255 moins chaque ', t('octet'), ' du masque.'),
        p('Dans un wildcard, un 0 signifie « ce ', t('bit'), ' doit correspondre » et un 1 « peu importe ». On le rencontre sur les équipements Cisco dans les ', t('ACL', 'acl'), ' et dans la configuration d\'OSPF (un ', t('protocole'), ' d\'échange de routes entre routeurs).'),
        code('Exemples Cisco IOS', [
          'access-list 10 permit 192.168.1.0 0.0.0.255',
          'router ospf 1',
          ' network 10.20.0.0 0.0.255.255 area 0',
        ].join('\n')),
        callout('warning', 'Ne pas confondre', 'Si vous collez un wildcard là où un masque est attendu, le calculateur le détecte (masque « non contigu ») et propose le masque correspondant. Voir l\'exemple sur les ACL.'),
      ],
    },
    {
      id: 'prive-public',
      title: 'Adresses privées, publiques et spéciales',
      summary: 'RFC 1918, NAT, CGNAT, boucle locale et plages de documentation.',
      keywords: ['privée', 'publique', 'spéciale', 'rfc 5737', 'multicast'],
      blocks: [
        p('Les ', t('adresses privées', 'rfc-1918'), ' sont réservées aux réseaux internes : chacun peut les utiliser chez soi ou en entreprise, mais elles ne circulent jamais sur Internet. Une adresse publique, au contraire, est unique au monde et attribuée par un fournisseur d\'accès.'),
        table('Plages à connaître', ['Plage', 'Nom', 'À retenir'], [
          [[c('10.0.0.0/8')], 'Privée', 'Grands réseaux d\'entreprise'],
          [[c('172.16.0.0/12')], 'Privée', [ 'De 172.16.0.0 à 172.31.255.255 ; piège : ', c('172.32.0.1'), ' est publique']],
          [[c('192.168.0.0/16')], 'Privée', 'Box et réseaux domestiques'],
          [[c('100.64.0.0/10')], [t('CGNAT', 'cgnat'), ' (RFC 6598)'], ['Adresse partagée par l\'opérateur : impossible d\'ouvrir un ', t('port'), ' vers chez soi']],
          [[c('127.0.0.0/8')], [t('Boucle locale', 'loopback')], 'La machine elle-même'],
          [[c('169.254.0.0/16')], [t('APIPA', 'apipa')], 'Symptôme d\'un échec de DHCP (service qui distribue les adresses)'],
          [[c('192.0.2.0/24'), ', ', c('198.51.100.0/24'), ', ', c('203.0.113.0/24')], 'Documentation (RFC 5737)', 'Exemples de cours, comme dans ce guide'],
          [[c('224.0.0.0/4')], 'Multicast', 'Diffusion vers un groupe de machines'],
        ]),
        p('Pour sortir sur Internet, une machine en adresse privée passe par le ', t('NAT', 'nat'), ' de la box ou du routeur, qui remplace son adresse par l\'adresse publique.'),
        p('Le ', go('cidr', 'calculateur'), ' classe chaque adresse automatiquement : badge « Privée », « Publique (routable sur Internet) » ou nom de la plage spéciale avec sa référence. Les adresses de ce guide s\'affichent donc « Documentation (TEST-NET-1, 2 ou 3) », c\'est normal.'),
      ],
    },
  ],
};

const PAREFEU: DocChapter = {
  id: 'pare-feu-flux',
  title: 'Pare-feu et flux réseau',
  intro: 'Serveurs, ports, TCP et UDP, actions de filtrage : les notions derrière chaque champ du générateur ufw / nftables.',
  tool: 'firewall',
  sections: [
    {
      id: 'client-serveur',
      title: 'Client, serveur et service à l\'écoute',
      summary: 'Qui attend, qui demande, et comment lister les services ouverts d\'une machine.',
      keywords: ['ss', 'netstat', 'écoute', 'listen'],
      blocks: [
        p('Un ', t('serveur', 'client-serveur'), ' est un programme qui attend des demandes ; un client (votre navigateur, par exemple) les envoie. Une même machine fait tourner plusieurs services en parallèle : web, ', t('SSH', 'ssh'), ', base de données.'),
        p('Un service « à l\'écoute » a ouvert un ', t('socket'), ' : il attend des connexions sur une adresse et un ', t('port'), '. Sous Linux, cette commande liste les services ', t('TCP', 'tcp'), ' à l\'écoute :'),
        code('Lister les services à l\'écoute (Linux)', 'sudo ss -tlnp'),
        ul(
          [c('-t'), ' : connexions TCP uniquement (', c('-u'), ' pour ', t('UDP', 'udp'), ') ;'],
          [c('-l'), ' : seulement les sockets à l\'écoute ;'],
          [c('-n'), ' : numéros bruts, sans traduire les ports en noms ;'],
          [c('-p'), ' : programme propriétaire du socket, ce qui exige ', t('sudo'), '.'],
        ),
        p('Lisez l\'adresse d\'écoute : ', c('0.0.0.0:22'), ' signifie « toutes les interfaces », donc joignable depuis le réseau ; ', c('127.0.0.1:5432'), ' signifie « la machine seule » (', t('boucle locale', 'loopback'), '), donc inaccessible de l\'extérieur même sans ', t('pare-feu'), '.'),
      ],
    },
    {
      id: 'ports',
      title: 'Les ports réseau',
      summary: 'Le numéro du service sur la machine, et les ports à connaître par cœur.',
      keywords: ['22', '80', '443', 'iana', 'bien connus'],
      blocks: [
        p('L\'', t('adresse IP', 'ipv4'), ' désigne la machine, le ', t('port'), ' désigne le service, comme l\'adresse d\'un immeuble et le numéro d\'appartement. C\'est un nombre de 16 ', t('bits', 'bit'), ', de 0 à 65535, associé à un ', t('protocole'), ' de transport.'),
        table('Ports à connaître', ['Port', 'Protocole', 'Service'], [
          ['22', [t('TCP', 'tcp')], [t('SSH', 'ssh'), ' : administration à distance']],
          ['53', [t('UDP', 'udp'), ' et TCP'], [t('DNS', 'dns'), ' : traduction des noms en adresses']],
          ['80', 'TCP', [t('HTTP', 'http'), ' : web non chiffré']],
          ['123', 'UDP', 'NTP : synchronisation de l\'heure'],
          ['443', 'TCP (et UDP pour HTTP/3)', 'HTTPS : web chiffré'],
          ['3389', 'TCP', 'RDP : bureau à distance Windows'],
          ['51820', 'UDP', [t('WireGuard', 'vpn'), ' : tunnel chiffré']],
        ]),
        p('Les ports 0 à 1023 sont dits « bien connus » : sous Linux, seul ', t('root', 'sudo'), ' peut ouvrir un service dessus. L\'IANA (organisme qui gère les numéros d\'Internet) tient le registre officiel (RFC 6335).'),
        callout('info', 'Pourquoi 22, 80 et 443 ?', 'Ce sont des conventions : le ', t('client', 'client-serveur'), ' sait où frapper sans qu\'on le lui dise. Changer le port de SSH réduit le bruit des robots dans les journaux, mais n\'est pas une mesure de sécurité en soi.'),
      ],
    },
    {
      id: 'tcp-udp',
      title: 'TCP et UDP',
      summary: 'Fiable avec accusé de réception, ou rapide sans connexion.',
      keywords: ['poignée de main', 'handshake', 'syn', 'ack'],
      blocks: [
        p('Deux ', t('protocoles', 'protocole'), ' de transport portent presque tout le trafic : ', t('TCP', 'tcp'), ' et ', t('UDP', 'udp'), '.'),
        table('Comparaison', ['Critère', 'TCP', 'UDP'], [
          ['Connexion', 'Établie avant l\'échange (poignée de main en 3 temps)', 'Aucune'],
          ['Fiabilité', 'Accusés de réception, retransmission', 'Aucune garantie'],
          ['Ordre', 'Garanti', 'Non garanti'],
          ['Vitesse', 'Plus lente (attentes)', 'Plus rapide'],
          ['Exemples', ['Web, ', t('SSH', 'ssh'), ', courriel'], [t('DNS', 'dns'), ', voix sur ', t('IP', 'ipv4'), ', jeux, ', t('VPN', 'vpn'), ' WireGuard, ', t('HTTP', 'http'), '/3']],
        ]),
        code('La poignée de main TCP', [
          'Client  --- SYN ------->  Serveur   « je veux me connecter »',
          'Client  <-- SYN-ACK ---   Serveur   « d\'accord, et toi ? »',
          'Client  --- ACK ------->  Serveur   « c\'est parti »',
        ].join('\n')),
        p('Analogie : TCP est une lettre recommandée avec accusé de réception, UDP une carte postale.'),
        p('Conséquence pour le ', t('pare-feu'), ' : une règle précise le protocole. Un DNS ouvert seulement en UDP échoue sur les grandes réponses, qui passent en TCP : d\'où l\'option « TCP + UDP » du ', go('firewall', 'générateur'), '.'),
      ],
    },
    {
      id: 'stateful',
      title: 'Pare-feu à états et politique par défaut',
      summary: 'Tout refuser par défaut, puis ouvrir le strict nécessaire.',
      keywords: ['established', 'related', 'deny incoming', 'liste blanche', 'anssi'],
      blocks: [
        p('Un ', t('pare-feu'), ' examine chaque paquet et lui applique la première règle qui correspond. Les pare-feux Linux modernes sont ', t('à états', 'stateful'), ' : ils retiennent les connexions ouvertes et laissent passer automatiquement leurs réponses (', c('established,related'), ').'),
        p('La ', t('politique par défaut', 'politique-defaut'), ' s\'applique quand aucune règle ne correspond. Recommandation de l\'ANSSI (filtrage en liste blanche) : refuser tout le trafic entrant, autoriser le sortant, puis ouvrir uniquement le nécessaire.'),
        code('Socle ufw proposé par le générateur', UFW_BASELINE),
        ul(
          [c('default deny incoming'), ' : tout ce qui entre est refusé, sauf règle contraire ;'],
          [c('default allow outgoing'), ' : la machine peut initier ses connexions (mises à jour, ', t('DNS', 'dns'), ') ;'],
          [c('limit … port 22'), ' : autorise ', t('SSH', 'ssh'), ' mais refuse une adresse qui tente 6 connexions ou plus en 30 secondes (anti ', t('brute force', 'brute-force'), ') ;'],
          [c('enable'), ' : active le pare-feu, maintenant et à chaque démarrage ;'],
          [c('status verbose'), ' : affiche les règles et les politiques actives.'],
        ),
      ],
    },
    {
      id: 'drop-reject',
      title: 'ALLOW, DENY (drop) et REJECT',
      summary: 'Ce que voit le client dans chaque cas, et quand choisir quoi.',
      keywords: ['allow', 'deny', 'accept', 'timeout', 'connection refused'],
      blocks: [
        p('Le ', t('pare-feu'), ' propose trois actions, nommées différemment dans ', t('ufw'), ' et ', t('nftables'), '. Elles diffèrent surtout par ce que perçoit le ', t('client', 'client-serveur'), '.'),
        table('Les trois actions', ['Action', 'ufw', 'nftables', 'Ce que voit le client', 'Usage'], [
          ['Autoriser', [c('allow')], [c('accept')], 'La connexion aboutit', 'Services légitimes'],
          ['Bloquer en silence', [c('deny')], [c('drop')], 'Rien, puis « délai dépassé » (timeout)', 'Trafic indésirable venu d\'Internet'],
          ['Refuser explicitement', [c('reject')], [c('reject')], 'Erreur immédiate « Connection refused »', 'Réseau interne, dépannage plus simple'],
        ]),
        p('Le ', t('rejet silencieux', 'drop'), ' ne répond rien : un scanner de ', t('ports', 'port'), ' ne distingue pas facilement un port filtré d\'une machine éteinte, et il est ralenti. Ce n\'est pas une sécurité en soi : un attaquant patient détecte quand même la machine.'),
        p('Le ', t('refus explicite', 'reject'), ' renvoie une réinitialisation ', t('TCP', 'tcp'), ' ou un message ', t('ICMP', 'icmp'), ' : le client légitime comprend tout de suite, sans attendre une à deux minutes.'),
        callout('ok', 'En pratique', 'Sur un serveur exposé à Internet : bloquer en silence le trafic indésirable. En interne : refuser explicitement, pour faciliter le dépannage.'),
      ],
    },
    {
      id: 'ordre-regles',
      title: 'L\'ordre des règles compte',
      summary: 'La première règle qui correspond l\'emporte : insérer un blocage en tête.',
      keywords: ['insert', 'numbered', 'priorité', 'première règle'],
      blocks: [
        p(t('ufw'), ' évalue ses règles dans l\'ordre et s\'arrête à la première qui correspond. Si une règle « autoriser ', t('SSH', 'ssh'), ' depuis partout » existe déjà, ajouter ensuite « bloquer 198.51.100.23 » ne protège pas SSH : l\'autorisation passe avant.'),
        code('Voir l\'ordre, puis insérer un blocage en tête', [
          'sudo ufw status numbered',
          'sudo ufw insert 1 deny from 198.51.100.23',
        ].join('\n')),
        ul(
          [c('status numbered'), ' : affiche les règles avec leur numéro d\'ordre ;'],
          [c('insert 1'), ' : place la nouvelle règle en première position.'],
        ),
        p(t('nftables'), ' évalue aussi les règles dans l\'ordre de la chaîne ; une règle ', c('accept'), ' termine le traitement du paquet dans cette chaîne. Le ', go('firewall', 'générateur'), ' affiche un avertissement dès qu\'une règle de blocage vise une source précise.'),
      ],
    },
    {
      id: 'outils-linux',
      title: 'ufw, nftables, iptables : qui fait quoi ?',
      summary: 'Un seul moteur dans le noyau, plusieurs façons de le configurer.',
      keywords: ['netfilter', 'noyau', 'nft', 'systemctl'],
      blocks: [
        p('Le filtrage réel est fait par ', t('netfilter'), ', dans le noyau Linux. Les outils ne servent qu\'à lui transmettre des règles :'),
        ul(
          [t('nftables'), ' (commande ', c('nft'), ') : l\'outil natif moderne, puissant, avec sa propre syntaxe ;'],
          [t('iptables'), ' : l\'ancien outil, souvent une simple couche de compatibilité aujourd\'hui ;'],
          [t('ufw'), ' : une interface simplifiée (par défaut sur Ubuntu) qui traduit des commandes lisibles en règles.'],
        ),
        callout('warning', 'Un seul outil par machine', 'Ne mélangez pas ufw et des règles nftables écrites à la main sur la même machine : deux jeux de règles coexistent, un blocage dans l\'un l\'emporte, et le diagnostic devient très difficile.'),
        code('Vérifier, activer puis contrôler un fichier nftables', [
          'sudo nft -c -f /etc/nftables.conf',
          'sudo systemctl enable --now nftables',
          'sudo nft list ruleset',
        ].join('\n')),
        ul(
          [c('-c'), ' : vérifie la syntaxe sans rien appliquer ; ', c('-f'), ' : lit les règles depuis un fichier ;'],
          [c('enable --now'), ' : démarre le service et l\'active à chaque démarrage ;'],
          [c('list ruleset'), ' : affiche les règles réellement actives.'],
        ),
      ],
    },
  ],
};

const JWT: DocChapter = {
  id: 'auth-jwt',
  title: 'Authentification et JWT',
  intro: 'Comment un site vous reconnaît après connexion, ce que contient un jeton JWT et pourquoi certains jetons sont dangereux.',
  tool: 'jwt',
  sections: [
    {
      id: 'authentification',
      title: 'Comment un site sait qui vous êtes',
      summary: 'HTTP oublie tout entre deux requêtes : il faut une preuve à chaque fois.',
      keywords: ['session', 'cookie', 'bearer', 'connexion'],
      blocks: [
        p(t('HTTP', 'http'), ' est ', t('sans état', 'stateless'), ' : chaque requête arrive seule et le ', t('serveur', 'client-serveur'), ' ne se souvient de rien. Après l\'', t('authentification'), ' (prouver qui l\'on est, par mot de passe par exemple), le site doit donc vous remettre une preuve à présenter à chaque requête : un ', t('cookie'), ' de session ou un ', t('jeton'), ', souvent un ', t('JWT', 'jwt'), '.'),
        table('Deux grandes familles', ['Critère', 'Session par cookie', 'Jeton JWT'], [
          ['Où est l\'information ?', 'Côté serveur (table des sessions)', ['Dans le jeton lui-même, ', t('signé', 'signature')]],
          ['Transport', 'Cookie envoyé automatiquement', [c('Authorization: Bearer …'), ' ajouté par l\'application']],
          ['Révocation', 'Immédiate : on supprime la session', 'Difficile avant l\'expiration'],
          ['Usage typique', 'Site web classique', [t('API', 'api'), ', applications mobiles, services entre eux']],
        ]),
        p('Ne confondez pas authentification et autorisation : la première dit QUI vous êtes, la seconde CE QUE vous avez le droit de faire. Une erreur 401 concerne la première, une erreur 403 la seconde.'),
      ],
    },
    {
      id: 'structure-jwt',
      title: 'Les trois parties d\'un JWT',
      summary: 'En-tête, charge utile et signature, séparés par des points.',
      keywords: ['header', 'payload', 'signature', 'claims', 'iss', 'sub', 'aud', 'exp'],
      blocks: [
        p('Un ', t('JWT', 'jwt'), ' ressemble à trois blocs de caractères séparés par des points. Chaque bloc est encodé en ', t('Base64URL', 'base64url'), '.'),
        code('Un JWT découpé', [
          'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9         en-tête       {"alg":"HS256","typ":"JWT"}',
          '.eyJzdWIiOiJhZG1pbiIsImV4cCI6MTc2NzIyNTYwMH0  charge utile  {"sub":"admin","exp":1767225600}',
          '.(signature)                                 signature     octets calculés avec la clé',
        ].join('\n')),
        ol(
          [b('En-tête'), ' : l\'algorithme de signature (', c('alg'), ') et le type de ', t('jeton'), '.'],
          [t('Charge utile', 'payload'), ' (payload) : les ', t('claims', 'claim'), ', informations sur l\'utilisateur et sur le jeton.'],
          [t('Signature'), ' : calculée par le ', t('serveur', 'client-serveur'), ' avec sa clé ; elle prouve que les deux premières parties n\'ont pas été modifiées.'],
        ),
        table('Claims standards (RFC 7519)', ['Claim', 'Nom complet', 'Signification'], [
          [[c('iss')], 'issuer', 'Émetteur : qui a créé le jeton'],
          [[c('sub')], 'subject', 'Sujet : l\'utilisateur concerné'],
          [[c('aud')], 'audience', 'Le service destinataire du jeton'],
          [[c('exp')], 'expiration', 'Date après laquelle le jeton est refusé'],
          [[c('nbf')], 'not before', 'Date avant laquelle le jeton est refusé'],
          [[c('iat')], 'issued at', 'Date d\'émission'],
          [[c('jti')], 'JWT ID', 'Identifiant unique, utile pour une liste de révocation'],
        ]),
      ],
    },
    {
      id: 'lisible',
      title: 'Pourquoi on peut lire un JWT sans mot de passe',
      summary: 'Encodé ne veut pas dire chiffré : la signature ne cache rien.',
      keywords: ['encodé', 'lisible', 'confidentialité', 'jwe'],
      blocks: [
        p(t('Base64URL', 'base64url'), ' est un encodage, pas un ', t('chiffrement'), ' : n\'importe qui retrouve le texte d\'origine, sans clé. Collez un ', t('jeton'), ' dans l\'', go('jwt', 'inspecteur'), ' : l\'en-tête et la ', t('charge utile', 'payload'), ' s\'affichent immédiatement.'),
        p('La ', t('signature'), ' ne cache rien : elle garantit seulement l\'intégrité et l\'origine. C\'est une lettre signée à la main : tout le monde peut la lire, personne ne peut la modifier sans que la signature devienne fausse.'),
        callout('danger', 'Conséquence', 'Ne mettez jamais de secret dans la charge utile : mot de passe, numéro de carte, données personnelles sensibles. L\'inspecteur signale en Critique les ', t('claims', 'claim'), ' dont le nom évoque un secret.'),
        p('Il existe une variante chiffrée, le ', t('JWE', 'jwe'), ', en 5 parties : seul son en-tête est lisible.'),
      ],
    },
    {
      id: 'signature-alg',
      title: 'Ce que garantit la signature : HMAC ou asymétrique',
      summary: 'Secret partagé (HS256) ou paire de clés (RS256, ES256, EdDSA).',
      keywords: ['hs256', 'rs256', 'es256', 'eddsa', 'confusion'],
      blocks: [
        p('La ', t('signature'), ' d\'un ', t('JWT', 'jwt'), ' est calculée avec une clé. Deux familles existent :'),
        table('Familles d\'algorithmes de signature', ['Famille', 'Valeurs de alg', 'Qui signe', 'Qui vérifie', 'Risque principal'], [
          [['Symétrique (', t('HMAC', 'hmac'), ')'], [c('HS256'), ', ', c('HS384'), ', ', c('HS512')], 'Le détenteur du secret', 'Le même secret', 'Secret faible cassé hors ligne'],
          [['Asymétrique (', t('clé publique', 'cle-publique'), ')'], [c('RS256'), ', ', c('ES256'), ', ', c('EdDSA')], 'La clé privée', 'La clé publique', 'Fuite de la clé privée'],
        ]),
        p('Avec HMAC, tout service capable de vérifier un ', t('jeton'), ' peut aussi en fabriquer : le secret est le même. Avec l\'asymétrique, les services ne détiennent que la clé publique : ils vérifient sans pouvoir signer.'),
        callout('warning', 'Attaque par confusion d\'algorithme', 'Si le ', t('serveur', 'client-serveur'), ' lit l\'algorithme dans le jeton au lieu de l\'imposer, un attaquant peut utiliser la clé publique RS256 (connue de tous) comme secret HS256 et forger un jeton accepté. Parade : le serveur fixe l\'algorithme attendu (RFC 8725, §3.1).'),
      ],
    },
    {
      id: 'dangers-jwt',
      title: 'Les pièges classiques des JWT',
      summary: 'alg none, absence d\'expiration, secret faible, données sensibles, clés embarquées.',
      keywords: ['none', 'exp', 'aud', 'jwk', 'jku', 'kid', 'vulnérabilité'],
      blocks: [
        ul(
          [c('alg: none'), ' : ', t('jeton'), ' non ', t('signé', 'signature'), '. Si le ', t('serveur', 'client-serveur'), ' l\'accepte, n\'importe qui fabrique un jeton administrateur. L\'inspecteur le signale en Critique, même écrit ', c('NoNe'), ' : changer la casse est une technique classique pour contourner un filtre.'],
          ['Pas de ', c('exp'), ' : le jeton reste valide pour toujours s\'il est volé.'],
          ['Durée de validité supérieure à 30 jours : l\'inspecteur la signale.'],
          ['Secret ', c('HS256'), ' faible : cassable hors ligne à partir d\'un seul jeton, avec un outil comme hashcat (logiciel de cassage de mots de passe).'],
          ['Données sensibles dans le ', t('payload'), ' : lisibles par quiconque intercepte le jeton.'],
          ['Pas de ', c('aud'), ' : un jeton émis pour un service peut être rejoué sur un autre.'],
          ['Paramètres ', c('jwk'), ', ', c('jku'), ', ', c('x5u'), ' ou ', c('kid'), ' suspects : le serveur ne doit jamais faire confiance à une clé ou à une adresse fournie par le jeton lui-même (vulnérabilité publique CVE-2018-0114).'],
        ),
        p('Références : RFC 8725 (bonnes pratiques pour les ', t('JWT', 'jwt'), ') et la fiche OWASP consacrée aux ', t('JSON', 'json'), ' Web Tokens.'),
      ],
    },
    {
      id: 'timestamp',
      title: 'Les dates d\'un JWT : le timestamp Unix',
      summary: 'Des secondes depuis 1970, à convertir pour lire exp, nbf et iat.',
      keywords: ['date', 'epoch', 'exp', 'iat', 'nbf', 'millisecondes'],
      blocks: [
        p('Les ', t('claims', 'claim'), ' ', c('exp'), ', ', c('nbf'), ' et ', c('iat'), ' contiennent un ', t('timestamp Unix', 'timestamp'), ' : le nombre de secondes écoulées depuis le 1ᵉʳ janvier 1970 à minuit UTC (temps universel coordonné).'),
        code('Convertir un timestamp (GNU/Linux)', [
          'date -d @1767225600',
          'date -u -d @1767225600 --iso-8601=seconds',
          'date +%s',
        ].join('\n')),
        ul(
          [c('-d @N'), ' : interprète N comme un timestamp et l\'affiche en heure locale ;'],
          [c('-u'), ' : affiche en UTC ; ', c('--iso-8601=seconds'), ' : format international ;'],
          [c('date +%s'), ' : affiche le timestamp actuel.'],
        ),
        callout('warning', 'Secondes ou millisecondes ?', 'JavaScript manipule des millisecondes (13 chiffres) ; un ', t('JWT', 'jwt'), ' attend des secondes (10 chiffres). Un ', c('exp'), ' en millisecondes rendrait le ', t('jeton'), ' valide pendant des millénaires : l\'inspecteur le détecte.'),
        p('L\'', go('jwt', 'inspecteur'), ' convertit chaque date en heure locale, en UTC et en durée relative (« dans 2 heures »), et rafraîchit le statut toutes les 30 secondes.'),
      ],
    },
    {
      id: 'stockage-jeton',
      title: 'Où une application doit-elle stocker un jeton ?',
      summary: 'Stockage local ou cookie HttpOnly : chaque choix a son risque.',
      keywords: ['localstorage', 'httponly', 'stockage'],
      blocks: [
        p('Côté navigateur, une application range son ', t('jeton'), ' à l\'un de ces deux endroits :'),
        table('Stockage d\'un jeton dans le navigateur', ['Stockage', 'Risque principal', 'Parade'], [
          ['localStorage (stockage local, lisible en JavaScript)', ['Tout script injecté (', t('XSS', 'xss'), ') lit et exfiltre le jeton'], [t('CSP', 'csp'), ' stricte, ', t('Trusted Types', 'trusted-types'), ', durée de vie courte']],
          [[t('Cookie', 'cookie'), ' HttpOnly, Secure, SameSite'], ['Envoyé automatiquement : risque de ', t('CSRF', 'csrf')], [c('SameSite=Lax'), ' ou ', c('Strict'), ', jeton anti-CSRF']],
        ]),
        p('Il n\'y a pas de solution parfaite : un XSS reste critique dans les deux cas, car le script injecté agit directement depuis la page. D\'où l\'importance des ', t('en-têtes de sécurité', 'en-tete'), ' (chapitre « Sécurité web »).'),
      ],
    },
  ],
};

const ENCODAGE: DocChapter = {
  id: 'encodage-hachage',
  title: 'Encodage, hachage et chiffrement',
  intro: 'Trois opérations souvent confondues : transporter, vérifier, protéger.',
  tool: 'encoding',
  sections: [
    {
      id: 'texte-octets',
      title: 'Du texte aux octets : ASCII, Unicode, UTF-8',
      summary: 'Un caractère n\'est qu\'un nombre, et « é » occupe deux octets.',
      keywords: ['caractère', 'encodage de caractères', 'latin-1'],
      blocks: [
        p('Un ordinateur ne stocke pas des lettres mais des ', t('octets', 'octet'), '. Une table associe un nombre à chaque caractère : l\'', t('ASCII', 'ascii'), ' (128 caractères, « A » vaut 65), puis ', t('Unicode', 'utf-8'), ', qui couvre toutes les écritures du monde.'),
        p('UTF-8 transforme les numéros Unicode en 1 à 4 octets, affichés ci-dessous en ', t('hexadécimal', 'hexadecimal'), '. Les caractères ASCII gardent 1 octet ; les lettres accentuées en prennent 2.'),
        table('Octets UTF-8 de quelques caractères', ['Caractère', 'Octets (hexadécimal)', 'Nombre d\'octets'], [
          ['A', [c('41')], '1'],
          ['é', [c('c3 a9')], '2'],
          ['€', [c('e2 82 ac')], '3'],
          ['✓', [c('e2 9c 93')], '3'],
        ]),
        callout('warning', 'Attention aux encodages différents', '« é » enregistré en UTF-8 ou en Latin-1 (ancien encodage d\'Europe occidentale) donne des octets différents, donc une ', t('empreinte', 'hash'), ' différente. L\'outil hache toujours les octets UTF-8 exacts du texte.'),
      ],
    },
    {
      id: 'encoder',
      title: 'Encoder : changer d\'écriture, pas protéger',
      summary: 'Base64, Base64URL, percent-encoding et hexadécimal sont réversibles par tous.',
      keywords: ['encodage', 'décoder', 'base64', 'url'],
      blocks: [
        p('Encoder, c\'est réécrire des ', t('octets', 'octet'), ' avec d\'autres symboles pour qu\'ils passent là où seuls certains caractères sont admis : URL, courriel, ', t('JSON', 'json'), '. Tout le monde peut décoder : il n\'y a pas de clé.'),
        table('Les encodages de l\'outil (exemple : « Hé »)', ['Encodage', 'Alphabet', 'Résultat', 'Usage'], [
          [[t('Base64', 'base64')], 'A-Z, a-z, 0-9, + et / (= de remplissage)', [c('SMOp')], ['Pièces jointes, Basic Auth (', t('authentification'), ' ', t('HTTP', 'http'), ' basique), Kubernetes (orchestrateur de conteneurs)']],
          [[t('Base64URL', 'base64url')], 'Idem avec - et _, sans =', [c('SMOp')], [t('JWT', 'jwt'), ', paramètres d\'URL']],
          [[t('Percent-encoding', 'encodage-url')], '%XX', [c('H%C3%A9')], 'URL, formulaires'],
          [[t('Hexadécimal', 'hexadecimal')], '0-9, a-f', [c('48c3a9')], [t('Empreintes', 'hash'), ', octets bruts']],
        ]),
        p('Base64 grossit les données d\'environ 33 % : 3 octets deviennent 4 caractères.'),
        callout('danger', 'Un encodage n\'est pas une protection', 'Un mot de passe « caché » en Base64 dans un fichier de configuration est un mot de passe en clair. Voir l\'exemple sur l\'en-tête Authorization: Basic.'),
      ],
    },
    {
      id: 'hacher',
      title: 'Hacher : l\'empreinte numérique',
      summary: 'Une empreinte de taille fixe, à sens unique, qui change au moindre bit.',
      keywords: ['sha-256', 'sha-512', 'collision', 'avalanche', 'intégrité'],
      blocks: [
        p('Une fonction de ', t('hachage', 'hash'), ' calcule, à partir de n\'importe quelle donnée, une empreinte de taille fixe, écrite en ', t('hexadécimal', 'hexadecimal'), '. Quatre propriétés la définissent :'),
        ul(
          [b('Déterministe'), ' : la même donnée donne toujours la même empreinte.'],
          [b('À sens unique'), ' : impossible de retrouver la donnée depuis l\'empreinte.'],
          [b('Résistante aux collisions'), ' : impossible en pratique de trouver deux données de même empreinte.'],
          [b('Effet avalanche'), ' : un seul ', t('bit'), ' modifié change environ la moitié de l\'empreinte.'],
        ),
        table('Algorithmes courants', ['Algorithme', 'Taille', 'Longueur hexadécimale', 'Statut'], [
          [[t('SHA-256', 'sha-256')], '256 bits', '64 caractères', 'Recommandé'],
          ['SHA-384', '384 bits', '96 caractères', 'Recommandé'],
          ['SHA-512', '512 bits', '128 caractères', 'Recommandé'],
          [[t('SHA-1', 'md5-sha1')], '160 bits', '40 caractères', 'Cassé (collisions)'],
          ['MD5', '128 bits', '32 caractères', 'Cassé (collisions)'],
        ]),
        p('L\'', go('encoding', 'outil Encodage / Hachage'), ' reconnaît l\'algorithme d\'une empreinte collée à sa longueur : 64, 96 ou 128 caractères.'),
      ],
    },
    {
      id: 'integrite',
      title: 'Intégrité n\'est pas authenticité',
      summary: 'Une empreinte prouve que le fichier est intact, pas qu\'il vient du bon éditeur.',
      keywords: ['gpg', 'signature', 'sha256sums', 'iso'],
      blocks: [
        p('Comparer l\'', t('empreinte', 'hash'), ' d\'un fichier téléchargé à celle publiée prouve qu\'aucun ', t('octet'), ' n\'a été corrompu ou modifié en route.'),
        p('Mais si un attaquant contrôle le site, il remplace à la fois le fichier et l\'empreinte. Pour l\'authenticité, l\'éditeur ', t('signe', 'signature'), ' le fichier d\'empreintes avec sa ', t('clé privée', 'cle-publique'), ' grâce à GPG (outil libre de signature et de ', t('chiffrement'), '). Vous vérifiez la signature avec sa clé publique, obtenue par un autre canal.'),
        code('Vérification complète : signature, puis empreintes', [
          'gpg --verify SHA256SUMS.sign SHA256SUMS',
          'sha256sum -c SHA256SUMS --ignore-missing',
        ].join('\n')),
        ul(
          [c('gpg --verify'), ' : contrôle que le fichier SHA256SUMS a bien été signé par la clé de l\'éditeur ;'],
          [c('sha256sum -c'), ' : recalcule l\'empreinte de chaque fichier listé et la compare ;'],
          [c('--ignore-missing'), ' : ignore les fichiers listés que vous n\'avez pas téléchargés.'],
        ),
      ],
    },
    {
      id: 'mots-de-passe',
      title: 'Le cas des mots de passe',
      summary: 'SHA-256 seul est trop rapide : il faut un sel et une fonction lente.',
      keywords: ['argon2', 'bcrypt', 'scrypt', 'stockage', 'owasp'],
      blocks: [
        p('Un ', t('serveur', 'client-serveur'), ' ne doit jamais stocker les mots de passe en clair, mais leur ', t('empreinte', 'hash'), '. Pourtant ', t('SHA-256', 'sha-256'), ' seul ne convient pas : il est conçu pour être rapide, et une carte graphique en teste des milliards par seconde.'),
        ul(
          ['Ajouter un ', t('sel'), ' unique par utilisateur, pour que deux mots de passe identiques aient des empreintes différentes ;'],
          ['Utiliser une fonction volontairement lente et gourmande en mémoire : Argon2id (recommandée par l\'OWASP), scrypt ou bcrypt.'],
        ),
        p('L\'outil Encodage / Hachage sert à vérifier des fichiers et des textes, pas à stocker des mots de passe.'),
      ],
    },
    {
      id: 'chiffrer',
      title: 'Chiffrer : protéger le secret avec une clé',
      summary: 'Réversible, mais seulement pour le détenteur de la clé.',
      keywords: ['aes', 'rsa', 'symétrique', 'asymétrique'],
      blocks: [
        p('Le ', t('chiffrement'), ' rend une donnée illisible sans la clé, et réversible avec elle.'),
        table('Deux familles de chiffrement', ['Type', 'Clés', 'Exemples', 'Usage'], [
          ['Symétrique', 'Une seule clé, partagée', 'AES-GCM, ChaCha20', 'Chiffrer un disque, de gros volumes'],
          ['Asymétrique', [t('Clé publique', 'cle-publique'), ' pour chiffrer, clé privée pour déchiffrer'], 'RSA, courbes elliptiques', ['Échanger une clé, ', t('signer', 'signature')]],
        ]),
        p('En pratique, on combine les deux : ', t('TLS', 'tls'), ' utilise l\'asymétrique pour s\'accorder sur une clé, puis le symétrique, plus rapide, pour les données.'),
        p('Cet outil ne chiffre rien, volontairement : le chiffrement exige une gestion des clés sérieuse, hors du périmètre d\'une boîte à outils de diagnostic.'),
      ],
    },
    {
      id: 'synthese',
      title: 'Synthèse : encoder, hacher, chiffrer',
      summary: 'Le réflexe : se demander qui peut revenir en arrière.',
      keywords: ['différence', 'comparaison', 'tableau'],
      blocks: [
        p('Trois opérations souvent confondues : encoder, ', t('hacher', 'hash'), ' et ', t('chiffrer', 'chiffrement'), '.'),
        table('Comparaison', ['Question', 'Encoder', 'Hacher', 'Chiffrer'], [
          ['Réversible ?', 'Oui, par tout le monde', 'Non', 'Oui, avec la clé'],
          ['Clé ?', 'Aucune', ['Aucune (sauf ', t('HMAC', 'hmac'), ')'], 'Oui'],
          ['But', 'Transporter', 'Vérifier l\'intégrité', 'Protéger la confidentialité'],
          ['Dans l\'application', [t('Base64', 'base64'), ', URL, ', t('hex', 'hexadecimal')], [t('SHA-256', 'sha-256'), ', SHA-384, SHA-512'], 'Aucun (hors périmètre)'],
        ]),
        callout('ok', 'Le réflexe', 'Devant une chaîne illisible, demandez-vous qui peut revenir en arrière : tout le monde (encodage), personne (empreinte) ou seulement le détenteur d\'une clé (chiffrement).'),
      ],
    },
  ],
};

const WEB: DocChapter = {
  id: 'securite-web',
  title: 'Sécurité web et en-têtes HTTP',
  intro: 'Requêtes, réponses et en-têtes invisibles : ce qu\'ils protègent et quelles attaques ils bloquent.',
  tool: 'headers',
  sections: [
    {
      id: 'http',
      title: 'Requête et réponse HTTP',
      summary: 'Méthode, chemin, en-têtes, code d\'état : l\'anatomie d\'un échange web.',
      keywords: ['requête', 'réponse', 'get', '200', '404', 'https'],
      blocks: [
        p('Quand vous ouvrez une page, le navigateur envoie une requête ', t('HTTP', 'http'), ' au ', t('serveur', 'client-serveur'), ', qui renvoie une réponse commençant par un ', t('code d\'état', 'code-etat'), '.'),
        code('Échange HTTP simplifié', [
          'GET /connexion HTTP/1.1          <- requête : méthode, chemin, version',
          'Host: www.example.org            <- en-têtes de requête',
          'User-Agent: Mozilla/5.0 …',
          '',
          'HTTP/1.1 200 OK                  <- réponse : code d\'état',
          'Content-Type: text/html          <- en-têtes de réponse',
          'Strict-Transport-Security: max-age=63072000',
          '                                 <- ligne vide, puis le contenu de la page',
        ].join('\n')),
        table('Codes d\'état à connaître', ['Code', 'Sens', 'Exemple'], [
          ['200', 'Succès', 'Page affichée'],
          ['301, 302', 'Redirection', 'De http:// vers https://'],
          ['401', 'Non authentifié', [t('Jeton', 'jeton'), ' absent, invalide ou expiré']],
          ['403', 'Interdit', 'Authentifié, mais sans le droit nécessaire'],
          ['404', 'Introuvable', 'Mauvaise adresse'],
          ['500', 'Erreur du serveur', 'Bug ou panne côté serveur'],
        ]),
        p('HTTPS est HTTP transporté dans ', t('TLS', 'tls'), ' : chiffré et authentifié par un certificat. ', t('Ports', 'port'), ' par défaut : 80 pour HTTP, 443 pour HTTPS.'),
      ],
    },
    {
      id: 'en-tetes',
      title: 'Les en-têtes, partie invisible de la réponse',
      summary: 'Les voir avec F12 ou curl, et pourquoi le navigateur leur obéit.',
      keywords: ['curl', 'headers', 'f12', 'head'],
      blocks: [
        p('Les ', t('en-têtes HTTP', 'en-tete'), ' sont des lignes « Nom: valeur » envoyées avant le contenu. La page ne les montre pas, mais le navigateur leur obéit : certains sont des consignes de sécurité.'),
        p('Pour les voir : ', t('F12', 'f12'), ', onglet Réseau, clic sur la requête, puis section En-têtes. Ou en ', t('ligne de commande', 'cli'), ' :'),
        code('Afficher les en-têtes de réponse', [
          'curl -sI https://www.example.org',
          'curl -sIL https://example.org',
          'curl -s -D - -o /dev/null https://www.example.org',
        ].join('\n')),
        ul(
          [c('-s'), ' : mode silencieux, sans barre de progression ;'],
          [c('-I'), ' : requête ', t('HEAD', 'methode-http'), ', qui ne demande que les en-têtes ;'],
          [c('-L'), ' : suit les redirections (l\'analyseur ne garde que la dernière réponse) ;'],
          [c('-D -'), ' : écrit les en-têtes reçus sur la sortie ; ', c('-o /dev/null'), ' : jette le contenu. Cette troisième forme montre les en-têtes d\'une vraie requête GET.'],
        ),
        callout('warning', 'Sous Windows', 'Dans Windows PowerShell, écrivez ', c('curl.exe'), ' au lieu de ', c('curl'), ', qui y est un alias d\'une autre commande (Invoke-WebRequest) refusant ces options. Remplacez aussi ', c('/dev/null'), ' par ', c('NUL'), '. Le cas du proxy d\'entreprise est détaillé dans l\'onglet « Modes d\'emploi », outil d\'en-têtes.'),
      ],
    },
    {
      id: 'origine',
      title: 'Origine et Same-Origin Policy',
      summary: 'Pourquoi un site ne peut pas lire vos données sur un autre site.',
      keywords: ['origin', 'sop', 'cors', 'isolation'],
      blocks: [
        p('Une ', t('origine'), ' est le triplet schéma + nom d\'hôte (nom de la machine) + ', t('port'), '. ', c('https://example.org'), ' et ', c('https://api.example.org'), ' sont deux origines différentes ; ', c('http://example.org'), ' aussi, à cause du schéma.'),
        p('La ', t('Same-Origin Policy', 'same-origin'), ' interdit à un script d\'une origine de lire les données d\'une autre. C\'est elle qui empêche un site piégé de lire votre messagerie ouverte dans un autre onglet. Le ', t('CORS', 'cors'), ' permet à un ', t('serveur', 'client-serveur'), ' d\'assouplir volontairement cette règle.'),
        callout('warning', 'Configurations dangereuses', 'Autoriser l\'origine ', c('null'), ', ou combiner ', c('Access-Control-Allow-Origin: *'), ' avec ', c('Access-Control-Allow-Credentials: true'), ', révèle souvent une configuration exploitable. L\'analyseur les signale.'),
      ],
    },
    {
      id: 'xss',
      title: 'Le XSS et ses parades : CSP, Trusted Types, nosniff',
      summary: 'Quand une donnée devient du code, et comment l\'empêcher.',
      keywords: ['injection', 'script', 'unsafe-inline', 'csp'],
      blocks: [
        p('Un ', t('XSS', 'xss'), ' survient quand une donnée contrôlée par un attaquant (commentaire, paramètre d\'URL, nom d\'utilisateur) est interprétée par le navigateur comme du code. Le script injecté agit avec les droits de la victime : il lit la page, vole un ', t('jeton'), ', agit à sa place.'),
        ul(
          [b('Stocké'), ' : le script est enregistré sur le ', t('serveur', 'client-serveur'), ' (dans un commentaire, par exemple) et servi à chaque visiteur.'],
          [b('Réfléchi'), ' : le script voyage dans un lien piégé et le serveur le renvoie tel quel.'],
          [t('DOM', 'dom'), ' : le JavaScript de la page insère lui-même la donnée dans la page, sans précaution.'],
        ),
        p('Parade n° 1 : ne jamais construire du HTML en assemblant des chaînes. Cette application crée chaque élément un par un et insère le texte comme du texte (fonctions ', c('h()'), ' et ', c('setText()'), ').'),
        p('Parade n° 2, en profondeur : la ', t('CSP', 'csp'), ' limite les sources de scripts ; ', t('Trusted Types', 'trusted-types'), ' bloque l\'affectation de chaînes aux fonctions qui interprètent du HTML ; ', t('X-Content-Type-Options', 'x-content-type-options'), ' empêche qu\'un fichier texte soit exécuté comme un script.'),
        callout('warning', 'unsafe-inline', 'Autoriser les scripts écrits directement dans la page (', c('\'unsafe-inline\''), ') annule l\'essentiel de la protection contre le XSS. Préférez des ', t('nonces', 'nonce'), ' ou des ', t('empreintes', 'hash'), '.'),
      ],
    },
    {
      id: 'clickjacking',
      title: 'Clickjacking : frame-ancestors et X-Frame-Options',
      summary: 'Empêcher l\'affichage de votre site dans un cadre piégé.',
      keywords: ['iframe', 'frame-ancestors', 'deny'],
      blocks: [
        p('Le ', t('clickjacking'), ' charge votre site dans un cadre invisible (une iframe, page intégrée dans une autre) placé sur un faux bouton : la victime croit cliquer « Jouer » et clique en réalité « Supprimer mon compte » chez vous.'),
        p('Parade moderne : la directive ', c('frame-ancestors \'none\''), ' de la ', t('CSP', 'csp'), '. Parade historique : ', t('X-Frame-Options', 'x-frame-options'), ' à ', c('DENY'), '. Cette application applique les deux.'),
      ],
    },
    {
      id: 'hsts',
      title: 'HSTS contre le SSL stripping',
      summary: 'Imposer HTTPS dès la première requête mémorisée.',
      keywords: ['strict-transport-security', 'preload', 'max-age', 'https'],
      blocks: [
        p('Quand on tape ', c('example.org'), ', le premier accès part souvent en ', t('HTTP', 'http'), ' clair, puis le ', t('serveur', 'client-serveur'), ' redirige vers HTTPS. Un intercepteur (Wi-Fi public piégé) peut bloquer cette redirection et garder la victime en clair : c\'est le ', t('SSL stripping', 'ssl-stripping'), '.'),
        p(t('HSTS', 'hsts'), ' (', c('max-age=63072000; includeSubDomains'), ') ordonne au navigateur de n\'utiliser que HTTPS pendant ', c('max-age'), ' secondes (ici deux ans), sous-domaines compris. Le navigateur ne le prend en compte que s\'il le reçoit en HTTPS, et le tout premier accès reste exposé.'),
        callout('danger', 'L\'option preload', 'Elle inscrit le domaine dans une liste intégrée aux navigateurs, ce qui protège aussi le premier accès. Mais elle est longue et difficile à annuler, et impose HTTPS à TOUS les sous-domaines. À réserver à un domaine entièrement maîtrisé (RFC 6797).'),
      ],
    },
    {
      id: 'referrer-permissions',
      title: 'Referrer-Policy et Permissions-Policy',
      summary: 'Limiter les fuites d\'URL et couper les API sensibles inutilisées.',
      keywords: ['referer', 'caméra', 'micro', 'géolocalisation'],
      blocks: [
        p('En suivant un lien, le navigateur indique au site de destination d\'où l\'on vient (en-tête ', c('Referer'), '). Si l\'URL contient un identifiant ou un ', t('jeton'), ', il fuit. La ', t('Referrer-Policy', 'referrer-policy'), ' limite cette fuite : ', c('no-referrer'), ' n\'envoie rien, ', c('strict-origin-when-cross-origin'), ' n\'envoie que le nom du site aux autres sites.'),
        p('La ', t('Permissions-Policy', 'permissions-policy'), ' désactive les ', t('API', 'api'), ' du navigateur que la page n\'utilise pas : ', c('camera=(), microphone=(), geolocation=()'), '. Un script injecté ne pourra pas allumer la caméra.'),
      ],
    },
    {
      id: 'cookies',
      title: 'Les attributs de sécurité des cookies',
      summary: 'Secure, HttpOnly et SameSite contre l\'interception, le XSS et le CSRF.',
      keywords: ['secure', 'httponly', 'samesite', 'session'],
      blocks: [
        p('Un ', t('cookie'), ' de session est la clé de votre compte : le voler revient à se connecter à votre place. Trois attributs le protègent :'),
        table('Attributs de protection', ['Attribut', 'Effet', 'Attaque limitée'], [
          [[c('Secure')], ['Envoyé uniquement en ', t('HTTPS', 'http')], 'Interception sur le réseau'],
          [[c('HttpOnly')], 'Illisible par JavaScript', [t('XSS', 'xss'), ' qui vole le cookie']],
          [[c('SameSite=Lax'), ' ou ', c('Strict')], 'Non envoyé lors de requêtes venant d\'autres sites', [t('CSRF', 'csrf')]],
        ]),
        p('L\'', go('headers', 'analyseur d\'en-têtes'), ' vérifie ces attributs pour chaque ', c('Set-Cookie'), ', en n\'affichant que le nom du cookie, jamais sa valeur (souvent un ', t('jeton'), ' de session).'),
      ],
    },
    {
      id: 'etude-de-cas',
      title: 'Étude de cas : les en-têtes de cette application',
      summary: 'La politique de sécurité de Cyber-Net Toolbox, directive par directive.',
      keywords: ['vercel.json', 'csp', 'exemple', 'cyber-net toolbox'],
      blocks: [
        p('Cette application s\'applique ce qu\'elle recommande. Voici sa ', t('CSP', 'csp'), ', lue directement dans ', c('vercel.json'), ' (fichier de configuration de l\'hébergeur Vercel) :'),
        code('Content-Security-Policy de Cyber-Net Toolbox', CSP.split('; ').join(';\n')),
        table('Directives principales', ['Directive', 'Effet'], [
          [[c('default-src \'none\'')], 'Tout est interdit par défaut'],
          [[c('script-src \'self\'')], 'Scripts du même site uniquement, aucun script inline'],
          [[c('style-src \'self\'')], 'Feuilles de style du même site, aucun style inline'],
          [[c('connect-src \'none\'')], 'Aucune connexion réseau lancée par la page'],
          [[c('frame-ancestors \'none\'')], ['Affichage en cadre interdit (anti-', t('clickjacking'), ')']],
          [[c('base-uri \'none\''), ', ', c('form-action \'none\'')], 'Ni balise base injectée, ni envoi de formulaire'],
          [[c('require-trusted-types-for \'script\'')], [t('Trusted Types', 'trusted-types'), ' imposé, sans aucune exception']],
        ]),
        p('S\'y ajoutent ', t('HSTS', 'hsts'), ' sur deux ans, ', t('nosniff', 'x-content-type-options'), ', ', t('Referrer-Policy', 'referrer-policy'), ' à ', c('no-referrer'), ', une ', t('Permissions-Policy', 'permissions-policy'), ' qui coupe caméra, micro et géolocalisation, et l\'isolation entre origines (', c('Cross-Origin-Opener-Policy'), ' et apparentés).'),
        p('Vérifiez-le : collez la sortie de ', c('curl -sI'), ' sur ce site dans l\'', go('headers', 'analyseur'), '.'),
      ],
    },
  ],
};

/** Ordre des catégories de la barre latérale : Réseau, Système & Linux, Sécurité & Crypto. */
export const BASICS: readonly DocChapter[] = [RESEAU, PAREFEU, WEB, PERMISSIONS, LVM, REGEX, DIFF, JWT, ENCODAGE, SSH, SECRETS];
