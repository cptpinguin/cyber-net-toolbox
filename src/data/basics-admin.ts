/**
 * Rubrique « Fondamentaux » : chapitres des modules d'administration système
 * et de cryptographie (chmod, LVM, regex, diff, SSH, secrets).
 *
 * Sources : pages de manuel POSIX et Linux (chmod(1), umask(2), lvm(8),
 * grep(1), diff(1), sshd_config(5)), RFC 9562 (UUID), RFC 8032 (Ed25519),
 * recommandations de l'ANSSI (usage sécurisé d'OpenSSH ; mots de passe) et
 * OWASP (ReDoS). Valeurs techniques importées du code pour éviter toute dérive.
 */
import { MAX_PATTERN_LENGTH, MAX_TEXT_LENGTH, TIME_BUDGET_MS } from '../tools/regex/regex';
import { STRENGTH_THRESHOLDS } from '../tools/secrets/secrets';
import { WORDLIST } from '../tools/secrets/wordlist';
import { KDF_DEFAULT } from '../tools/ssh/ssh';
import { c, callout, code, go, ol, p, t, table, ul } from './build';
import type { DocChapter } from './model';

const NUMBER = new Intl.NumberFormat('fr-FR');
const WORD_BITS = Math.log2(WORDLIST.length).toLocaleString('fr-FR', { maximumFractionDigits: 2 });

/* ================================================================== */
/* Permissions Unix                                                    */
/* ================================================================== */

export const PERMISSIONS: DocChapter = {
  id: 'permissions-unix',
  title: 'Permissions Unix : chmod, umask et bits spéciaux',
  intro: 'Qui peut lire, modifier ou exécuter un fichier sous Linux, et comment l\'écrire en chiffres comme en lettres.',
  tool: 'chmod',
  sections: [
    {
      id: 'droits-rwx',
      title: 'Lire les droits : propriétaire, groupe, autres',
      summary: 'Trois catégories d\'utilisateurs, trois droits chacune.',
      keywords: ['ls -l', 'rwx', 'propriétaire', 'groupe', 'droits'],
      blocks: [
        p('Chaque fichier appartient à un compte (son propriétaire) et à un groupe. La commande ', c('ls -l'), ' affiche ses droits sous forme de dix caractères :'),
        code('Exemple de sortie de ls -l', '-rwxr-x--- 1 alice dev 4096 déc.  3 08:14 deploy.sh'),
        ul(
          ['le 1er caractère est le type : ', c('-'), ' fichier, ', c('d'), ' répertoire, ', c('l'), ' lien symbolique ;'],
          ['puis trois groupes de trois lettres : le propriétaire (u, ici alice), le groupe (g, ici dev) et les autres (o, tous les autres comptes) ;'],
          ['dans chaque groupe, ', c('r'), ' lecture, ', c('w'), ' écriture, ', c('x'), ' exécution ; un tiret signifie « droit absent ».'],
        ),
        table('Ce que signifie chaque droit', ['Droit', 'Sur un fichier', 'Sur un répertoire'], [
          [[c('r')], 'Lire le contenu', 'Lister les noms qu\'il contient (ls)'],
          [[c('w')], 'Modifier le contenu', 'Créer, renommer ou supprimer des fichiers dedans'],
          [[c('x')], 'Exécuter comme un programme', 'Le traverser (cd, accéder aux fichiers par leur chemin)'],
        ]),
        callout('warning', 'Piège classique', 'Supprimer un fichier dépend des droits du RÉPERTOIRE qui le contient, pas de ceux du fichier : un fichier en lecture seule se supprime si le répertoire est accessible en écriture.'),
      ],
    },
    {
      id: 'notation-octale',
      title: 'Notation octale et notation symbolique',
      summary: 'r = 4, w = 2, x = 1 : chaque catégorie devient un chiffre de 0 à 7.',
      keywords: ['octal', '755', '644', '600', 'symbolique', 'u=rwx'],
      blocks: [
        p('En notation octale (base 8), chaque catégorie est la somme de ses droits : r vaut 4, w vaut 2, x vaut 1. ', c('rwxr-x---'), ' devient 7 (4+2+1), 5 (4+1), 0, soit ', c('750'), '.'),
        table('Modes courants', ['Mode', 'Affichage', 'Usage typique'], [
          [[c('644')], [c('rw-r--r--')], 'Fichier de configuration lisible par tous (page web, fichier de /etc non sensible)'],
          [[c('640')], [c('rw-r-----')], 'Configuration réservée à un groupe de service'],
          [[c('600')], [c('rw-------')], ['Secret : ', t('clé privée', 'cle-publique'), ', fichier de mots de passe, .env']],
          [[c('755')], [c('rwxr-xr-x')], 'Script ou répertoire public'],
          [[c('750')], [c('rwxr-x---')], 'Répertoire d\'application réservé à une équipe'],
          [[c('700')], [c('rwx------')], ['Répertoire personnel ou ', c('~/.ssh')]],
        ]),
        p('La notation symbolique décrit les droits par catégorie : ', c('chmod u=rwx,g=rx,o= fichier'), ' fixe exactement 750. Elle sait aussi ajouter ou retirer un droit sans toucher aux autres : ', c('chmod g+w'), ', ', c('chmod o-r'), '.'),
      ],
    },
    {
      id: 'bits-speciaux',
      title: 'Bits spéciaux : SUID, SGID et sticky bit',
      summary: 'Le quatrième chiffre (4000, 2000, 1000) et les lettres s et t.',
      keywords: ['suid', 'sgid', 'sticky', 'setuid', 'setgid', '4755', '1777', 'élévation de privilèges'],
      blocks: [
        p('Un quatrième chiffre octal, placé devant les trois autres, porte trois ', t('bits', 'bit'), ' spéciaux :'),
        table('Les trois bits spéciaux', ['Bit', 'Valeur', 'Effet', 'Exemple'], [
          [[t('SUID', 'suid')], '4000', 'Le programme s\'exécute avec les droits de son propriétaire', [c('/usr/bin/passwd'), ' (4755)']],
          [[t('SGID', 'sgid')], '2000', 'Exécutable : droits du groupe. Répertoire : les nouveaux fichiers héritent du groupe', 'Dossier partagé d\'une équipe (2770)'],
          [[t('Sticky bit', 'sticky-bit')], '1000', 'Dans un répertoire partagé, seul le propriétaire d\'un fichier peut le supprimer', [c('/tmp'), ' (1777)']],
        ]),
        p('À l\'affichage, le bit spécial remplace le x de sa catégorie : ', c('s'), ' (SUID, SGID) ou ', c('t'), ' (sticky) en minuscule si le x est présent, en MAJUSCULE s\'il est absent (', c('rwSr--r--'), ' : SUID sans exécution, réglage incohérent).'),
        callout('danger', 'SUID et élévation de privilèges', 'Un programme SUID appartenant à ', t('root', 'sudo'), ' (superutilisateur) donne les pleins pouvoirs à quiconque parvient à le détourner. C\'est l\'une des premières choses qu\'un attaquant cherche sur une machine compromise.'),
        code('Inventorier les programmes SUID et SGID (lecture seule)', 'sudo find / -xdev -type f \\( -perm -4000 -o -perm -2000 \\) -exec ls -l {} + 2>/dev/null'),
        p(c('-xdev'), ' reste sur le système de fichiers de départ ; ', c('-perm -4000'), ' sélectionne les fichiers qui portent AU MOINS ce bit ; ', c('2>/dev/null'), ' masque les messages « Permission denied ». Comparez la liste à celle d\'une installation saine : tout ajout inexpliqué est suspect.'),
      ],
    },
    {
      id: 'umask-calcul',
      title: 'umask : les droits des fichiers qui naissent',
      summary: 'Un masque retiré des droits par défaut, par un ET NON et non par une soustraction.',
      keywords: ['umask', '022', '027', '077', 'droits par défaut'],
      blocks: [
        p('Un programme demande 666 (rw pour tous) pour un nouveau fichier et 777 pour un nouveau répertoire. Le noyau retire alors les ', t('bits', 'bit'), ' du ', t('umask'), ' : mode final = mode demandé ET NON umask.'),
        table('umask courants', ['umask', 'Nouveau fichier', 'Nouveau répertoire', 'Contexte'], [
          [[c('022')], '644', '755', 'Valeur par défaut de la plupart des distributions'],
          [[c('027')], '640', '750', [t('Serveur', 'client-serveur'), ' durci : rien pour les « autres »']],
          [[c('077')], '600', '700', 'Compte de service manipulant des secrets'],
        ]),
        callout('warning', 'La soustraction est fausse', 'Avec ', c('umask 033'), ', « 666 − 033 » donne 633, mais le vrai résultat est 644 : on ne peut pas retirer un x qui n\'était pas demandé. Seul le ET NON est juste ; le calculateur affiche les deux pour le montrer.'),
        p('Pour le lire : ', c('umask'), ' (ou ', c('umask -S'), ' en lettres). Pour le changer durablement pour un compte : ', c('~/.profile'), ' ; pour un service systemd : la directive ', c('UMask='), ' de son unité.'),
      ],
    },
    {
      id: 'moindre-privilege',
      title: 'Moindre privilège : corriger un « Permission denied » proprement',
      summary: 'Jamais 777 : identifier qui doit accéder, puis donner le strict nécessaire.',
      keywords: ['777', 'permission denied', 'chown', 'groupe', 'acl', 'setfacl'],
      blocks: [
        p('Face à « Permission denied », ', c('chmod 777'), ' « marche » mais ouvre le fichier en écriture à tous les comptes, y compris un service web compromis. La bonne démarche :'),
        ol(
          ['Identifier le compte qui échoue (', c('ps -o user= -p PID'), ' pour un service) et les droits actuels (', c('stat -c \'%a %U:%G\' fichier'), ').'],
          ['Si le fichier doit appartenir à ce compte : ', c('sudo chown compte:groupe fichier'), ' (chown change le propriétaire, ', t('chmod'), ' les droits).'],
          ['Si plusieurs comptes doivent y accéder : un groupe commun, puis ', c('chmod 640'), ' ou ', c('chmod 750'), '.'],
          ['Pour un besoin plus fin (un compte précis en plus du groupe) : une ', t('ACL', 'acl'), ' POSIX avec ', c('setfacl -m u:compte:r fichier'), ', vérifiable avec ', c('getfacl'), '.'],
        ),
        p('Le ', go('chmod', 'calculateur de permissions'), ' signale les réglages dangereux : 777, écriture pour les autres, ', t('SUID', 'suid'), ', propriétaire moins bien servi que les autres.'),
      ],
    },
  ],
};

/* ================================================================== */
/* LVM                                                                  */
/* ================================================================== */

export const LVM: DocChapter = {
  id: 'stockage-lvm',
  title: 'Stockage : LVM, ext4 et XFS',
  intro: 'Regrouper des disques, découper des volumes, les agrandir sans arrêter le service.',
  tool: 'lvm',
  sections: [
    {
      id: 'pourquoi-lvm',
      title: 'Pourquoi LVM plutôt que des partitions',
      summary: 'Une couche souple entre les disques et les systèmes de fichiers.',
      keywords: ['partition', 'agrandir', 'souplesse', 'snapshot'],
      blocks: [
        p('Une partition classique a une taille fixée à la création : l\'agrandir suppose souvent de déplacer les partitions voisines, machine arrêtée. ', t('LVM', 'lvm'), ' ajoute une couche intermédiaire qui rend l\'espace souple :'),
        ul(
          ['agrandir un volume plein, à chaud, en ajoutant un disque ;'],
          ['répartir un même volume sur plusieurs disques ;'],
          ['prendre un instantané (snapshot) avant une mise à jour risquée.'],
        ),
        p('En contrepartie, une couche de plus à comprendre et à surveiller. Les installateurs de Red Hat, Rocky Linux et Ubuntu Server proposent LVM par défaut.'),
      ],
    },
    {
      id: 'pv-vg-lv',
      title: 'Les trois couches : PV, VG, LV',
      summary: 'Des disques (PV) versés dans un réservoir (VG) dans lequel on taille des volumes (LV).',
      keywords: ['pvcreate', 'vgcreate', 'lvcreate', 'pvs', 'vgs', 'lvs', 'extent'],
      blocks: [
        p(t('LVM', 'lvm'), ' empile trois couches :'),
        table('Les couches de LVM', ['Couche', 'Rôle', 'Créer', 'Afficher'], [
          [[t('PV', 'pv'), ' (volume physique)'], 'Disque ou partition préparé pour LVM', [c('pvcreate /dev/sdb')], [c('pvs')]],
          [[t('VG', 'vg'), ' (groupe de volumes)'], 'Réservoir d\'espace formé de un ou plusieurs PV', [c('vgcreate vg_data /dev/sdb')], [c('vgs')]],
          [[t('LV', 'lv'), ' (volume logique)'], 'Volume utilisable, formaté puis monté', [c('lvcreate -n lv_srv -L 20G vg_data')], [c('lvs')]],
        ]),
        p('Le volume apparaît sous ', c('/dev/vg_data/lv_srv'), ' (lien vers ', c('/dev/mapper/vg_data-lv_srv'), '). Les commandes d\'affichage sont en lecture seule : lancez-les avant et après chaque opération.'),
        code('État complet du stockage (lecture seule)', 'lsblk -f\nsudo pvs\nsudo vgs\nsudo lvs\ndf -hT'),
        p(c('lsblk -f'), ' montre l\'arbre disques, partitions, volumes et leurs systèmes de fichiers ; ', c('df -hT'), ' l\'espace utilisé de chaque point de montage, avec son type, en unités lisibles.'),
      ],
    },
    {
      id: 'ext4-xfs',
      title: 'ext4 ou XFS : ce que chacun sait faire',
      summary: 'Les deux s\'agrandissent à chaud ; seul ext4 se réduit, et seulement démonté.',
      keywords: ['ext4', 'xfs', 'resize2fs', 'xfs_growfs', 'réduire'],
      blocks: [
        p('Les deux systèmes de fichiers les plus courants sont ', t('ext4'), ' et ', t('XFS', 'xfs'), '.'),
        table('Comparaison', ['Opération', 'ext4', 'XFS'], [
          ['Système par défaut de', 'Debian, Ubuntu', 'Red Hat, Rocky, Alma Linux'],
          ['Agrandir, monté', [c('resize2fs'), ' : oui'], [c('xfs_growfs'), ' : oui']],
          ['Réduire', 'Oui, démonté, après vérification', 'Impossible'],
          ['Vérifier et réparer', [c('e2fsck -f')], [c('xfs_repair')]],
        ]),
        callout('danger', 'XFS ne se réduit jamais', 'Aucun outil ne sait réduire XFS. La seule voie est de sauvegarder (', c('xfsdump'), '), supprimer et recréer un volume plus petit, reformater, puis restaurer. Choisissez la taille d\'un volume XFS avec prudence : mieux vaut commencer petit et agrandir.'),
      ],
    },
    {
      id: 'etendre-volume',
      title: 'Agrandir un volume plein',
      summary: 'Ajouter de l\'espace au VG si besoin, puis agrandir LV et système de fichiers ensemble.',
      keywords: ['lvextend', 'lvresize', 'vgextend', 'disque plein', '-r'],
      blocks: [
        ol(
          ['Vérifier l\'espace libre du réservoir : colonne VFree de ', c('sudo vgs'), '.'],
          ['S\'il manque de la place : préparer un nouveau disque (', c('pvcreate'), ') et l\'ajouter au réservoir (', c('vgextend'), ').'],
          ['Agrandir volume ET système de fichiers en une commande : ', c('sudo lvresize -r -L +10G /dev/vg_data/lv_srv'), '.'],
          ['Contrôler le résultat : ', c('df -hT /srv/data'), '.'],
        ),
        p('Le « + » ajoute de l\'espace ; sans lui, la valeur est la taille FINALE. L\'option ', c('-r'), ' (', c('--resizefs'), ') enchaîne l\'agrandissement du système de fichiers : sans elle, le volume grandit mais ', c('df'), ' n\'affiche aucun gain.'),
      ],
    },
    {
      id: 'reduire-volume',
      title: 'Réduire un volume : l\'opération dangereuse',
      summary: 'Sauvegarde, démontage, et un ordre strict : système de fichiers d\'abord, volume ensuite.',
      keywords: ['lvreduce', 'réduire', 'umount', 'perte de données'],
      blocks: [
        p('Réduire le volume AVANT le système de fichiers coupe la fin des données : elles sont perdues. ', c('lvreduce -r'), ' fait les étapes dans le bon ordre (vérification ', c('e2fsck -f'), ', réduction ', c('resize2fs'), ', puis réduction du volume), mais seulement sur un ', t('ext4'), ' démonté.'),
        ol(
          ['Sauvegarder, et vérifier que la sauvegarde se relit.'],
          ['Contrôler l\'espace occupé (', c('df -h'), ') : la taille finale doit le dépasser largement.'],
          ['Démonter (', c('sudo umount /srv/data'), ') ; si « target is busy », ', c('sudo fuser -vm /srv/data'), ' liste les processus qui l\'utilisent.'],
          ['Réduire : ', c('sudo lvreduce -r -L 15G /dev/vg_data/lv_srv'), ' (15G = taille finale).'],
          ['Remonter et vérifier les fichiers.'],
        ),
        callout('warning', 'Système et données vitales', 'Le volume racine (', c('/'), ') ne peut pas être démonté pendant que le système tourne : sa réduction se fait depuis un système de secours. Sur une machine de production, planifiez une fenêtre de maintenance.'),
      ],
    },
    {
      id: 'fstab-uuid',
      title: 'Monter durablement : /etc/fstab et UUID',
      summary: 'Désigner le volume par son UUID et vérifier fstab avant de redémarrer.',
      keywords: ['fstab', 'mount', 'uuid', 'blkid', 'findmnt', 'démarrage'],
      blocks: [
        p('Un montage fait à la main disparaît au redémarrage. Pour le rendre permanent, on ajoute une ligne à ', c('/etc/fstab'), ' qui désigne le volume par son ', t('UUID', 'uuid'), ', un identifiant stable que donne ', c('blkid'), '.'),
        code('Ligne /etc/fstab type', 'UUID=0f6c1d2e-...  /srv/data  ext4  defaults  0 2'),
        p('Colonnes : volume, point de montage, type, options, sauvegarde (0), ordre de vérification au démarrage (2 pour ', t('ext4'), ', 0 pour ', t('XFS', 'xfs'), ' qui se vérifie autrement).'),
        callout('danger', 'Une erreur dans fstab peut bloquer le démarrage', 'Sauvegardez le fichier (', c('sudo cp /etc/fstab /etc/fstab.bak'), ') et validez-le avec ', c('sudo findmnt --verify'), ' AVANT de redémarrer. Pour un disque amovible ou non vital, l\'option ', c('nofail'), ' évite qu\'une absence bloque le démarrage.'),
      ],
    },
  ],
};

/* ================================================================== */
/* Expressions régulières                                              */
/* ================================================================== */

export const REGEX: DocChapter = {
  id: 'regex-journaux',
  title: 'Expressions régulières et analyse de journaux',
  intro: 'Décrire un motif de texte pour retrouver, compter et extraire des lignes de journaux.',
  tool: 'regex',
  sections: [
    {
      id: 'regex-bases',
      title: 'Les briques d\'une expression régulière',
      summary: 'Caractères, classes, ancres et quantificateurs.',
      keywords: ['classe', 'quantificateur', 'ancre', '\\d', '\\s', 'point'],
      blocks: [
        p('Une ', t('regex', 'regex'), ' décrit une famille de textes. Les lettres et chiffres se cherchent tels quels ; quelques caractères ont un sens particulier :'),
        table('Syntaxe essentielle', ['Élément', 'Signification', 'Exemple'], [
          [[c('.')], 'N\'importe quel caractère (sauf saut de ligne)', [c('a.c'), ' trouve abc, a-c']],
          [[c('[abc]'), ', ', c('[0-9]')], 'Un caractère parmi ceux listés', [c('[0-9]'), ' : un chiffre']],
          [[c('[^ ]')], 'Un caractère SAUF ceux listés', [c('[^ ]+'), ' : un mot sans espace']],
          [[c('\\d'), ', ', c('\\s'), ', ', c('\\w')], 'Chiffre, espace blanc, caractère de mot (lettre, chiffre, _)', [c('\\d+'), ' : un nombre']],
          [[c('^'), ', ', c('$')], 'Début et fin de ligne (avec le drapeau m)', [c('^Dec'), ' : ligne commençant par Dec']],
          [[c('*'), ', ', c('+'), ', ', c('?')], 'Répéter 0 ou plus, 1 ou plus, 0 ou 1 fois', [c('ab?c'), ' trouve ac et abc']],
          [[c('{2,4}')], 'Répéter de 2 à 4 fois', [c('\\d{1,3}'), ' : 1 à 3 chiffres']],
          [[c('\\.')], 'Le caractère spécial lui-même (échappé)', [c('192\\.0'), ' : un vrai point']],
        ]),
      ],
    },
    {
      id: 'regex-groupes',
      title: 'Groupes, alternatives et drapeaux',
      summary: 'Capturer un morceau, proposer des variantes, régler la casse.',
      keywords: ['groupe', 'capture', 'alternative', 'drapeau', 'flag', 'groupe nommé'],
      blocks: [
        ul(
          [c('(…)'), ' capture un morceau, numéroté $1, $2… dans l\'ordre des parenthèses ouvrantes. Dans ', c('from (\\S+) port (\\d+)'), ', $1 est l\'adresse et $2 le numéro de ', t('port'), '.'],
          [c('(?<nom>…)'), ' crée un groupe nommé, plus lisible ; ', c('(?:…)'), ' groupe sans capturer.'],
          [c('a|b'), ' propose une alternative : ', c('(GET|POST)'), ' trouve l\'une ou l\'autre méthode.'],
        ),
        table('Drapeaux', ['Drapeau', 'Effet', 'Équivalent grep'], [
          [[c('g')], 'Toutes les correspondances, pas seulement la première', 'Comportement normal de grep -o'],
          [[c('i')], 'Majuscules et minuscules équivalentes', [c('grep -i')]],
          [[c('m')], [c('^'), ' et ', c('$'), ' valent pour chaque ligne'], 'Comportement normal de grep (ligne par ligne)'],
        ]),
      ],
    },
    {
      id: 'journaux-linux',
      title: 'Où sont les journaux sous Linux',
      summary: 'Fichiers de /var/log et journal de systemd.',
      keywords: ['auth.log', 'secure', 'journalctl', 'syslog', 'access.log', 'var/log'],
      blocks: [
        table('Journaux utiles', ['Contenu', 'Debian / Ubuntu', 'Red Hat / Rocky'], [
          [['Connexions et ', t('sudo')], [c('/var/log/auth.log')], [c('/var/log/secure')]],
          ['Messages système', [c('/var/log/syslog')], [c('/var/log/messages')]],
          ['Accès au site web', [c('/var/log/nginx/access.log')], [c('/var/log/nginx/access.log')]],
        ]),
        p('Sur les systèmes récents, systemd conserve aussi un journal ', t('binaire'), ' que ', c('journalctl'), ' sait filtrer :'),
        code('Lire le journal du service SSH (lecture seule)', 'sudo journalctl -u ssh --since "1 hour ago" --no-pager'),
        p(c('-u'), ' choisit l\'unité (', c('sshd'), ' sur Red Hat), ', c('--since'), ' limite la période, ', c('--no-pager'), ' affiche tout d\'un coup pour pouvoir le filtrer avec grep.'),
        callout('warning', 'Journaux et données personnelles', 'Un journal contient des adresses, des noms de comptes, parfois des URL avec des paramètres. Ceux de votre entreprise ne se collent ni dans un outil en ligne, ni dans un ticket public : le testeur de cette application, lui, travaille localement.'),
      ],
    },
    {
      id: 'grep-ere',
      title: 'JavaScript, grep -E et grep -P : trois dialectes',
      summary: 'Ce qui marche dans le testeur ne marche pas toujours tel quel dans grep.',
      keywords: ['grep', 'ere', 'pcre', 'posix', 'grep -e', 'grep -p'],
      blocks: [
        p('Le testeur utilise le moteur JavaScript du navigateur. Sur un ', t('serveur', 'client-serveur'), ', on utilise grep, qui parle d\'autres dialectes :'),
        table('Dialectes', ['Dialecte', 'Commande', 'Particularités'], [
          ['POSIX étendu (ERE)', [c('grep -E')], ['Partout (GNU, BusyBox, macOS). Pas de ', c('\\d'), ' : écrire ', c('[0-9]'), ' ; pas de ', c('(?:…)'), ' ni d\'assertion']],
          ['PCRE', [c('grep -P')], 'Proche de JavaScript ; disponible avec GNU grep seulement'],
          ['JavaScript', 'Testeur de cette application', 'Groupes nommés, drapeaux g, i, m'],
        ]),
        p('L\'outil traduit votre motif en ERE quand c\'est possible (', c('\\d'), ' devient ', c('[0-9]'), ', ', c('\\s'), ' devient ', c('[[:space:]]'), '), sinon il propose ', c('grep -P'), '. Le motif est placé entre apostrophes, seule forme que le ', t('shell', 'cli'), ' n\'interprète pas : un motif contenant lui-même une apostrophe est refusé plutôt que modifié en silence.'),
      ],
    },
    {
      id: 'redos-risque',
      title: 'ReDoS : quand une regex bloque le processeur',
      summary: 'Certaines constructions explosent en temps de calcul sur un texte qui ne correspond pas.',
      keywords: ['redos', 'backtracking', 'retour arrière', 'performance', 'déni de service'],
      blocks: [
        p('Les moteurs de JavaScript, PCRE, Python ou Java fonctionnent par retour arrière : quand une piste échoue, ils en essaient une autre. Avec ', c('(a+)+$'), ' et une ligne de 30 « a » suivie d\'un « b », le moteur essaie plus d\'un milliard de découpages : c\'est un ', t('ReDoS', 'redos'), '.'),
        table('Constructions à risque', ['Motif', 'Risque', 'Réécriture'], [
          [[c('(a+)+'), ', ', c('(\\w+\\s?)*')], 'Exponentiel : quantificateurs imbriqués', [c('a+'), ', ', c('[\\w\\s]*')]],
          [[c('(a|ab)*')], 'Alternatives qui se chevauchent', 'Branches exclusives'],
          [[c('.*.*.*=')], 'Polynomial : plusieurs .* qui se disputent le texte', [c('[^=]*=')]],
        ]),
        p('Le testeur analyse chaque motif avant de l\'exécuter : il BLOQUE les quantificateurs imbriqués (vous pouvez passer outre en connaissance de cause), avertit pour les autres cas, et arrête une recherche qui dépasse ', `${TIME_BUDGET_MS} ms`, '. Les motifs sont limités à ', NUMBER.format(MAX_PATTERN_LENGTH), ' caractères et le texte à ', NUMBER.format(MAX_TEXT_LENGTH), '.'),
        callout('info', 'grep n\'a pas ce problème', 'GNU grep -E utilise un automate sans retour arrière : son temps reste proportionnel à la taille du fichier. Le risque concerne surtout le code d\'une application qui applique une ', t('regex', 'regex'), ' à une saisie d\'utilisateur (référence : OWASP, « Regular expression Denial of Service »).'),
      ],
    },
  ],
};

/* ================================================================== */
/* Comparaison de textes                                               */
/* ================================================================== */

export const DIFF: DocChapter = {
  id: 'comparer-textes',
  title: 'Comparer deux textes : diff et format unifié',
  intro: 'Repérer ce qui a changé entre deux configurations, et le lire comme diff -u ou git diff.',
  tool: 'diff',
  sections: [
    {
      id: 'pourquoi-diff',
      title: 'À quoi sert une comparaison',
      summary: 'Avant une modification, après un incident, entre deux serveurs.',
      keywords: ['dérive', 'configuration', 'audit', 'avant après'],
      blocks: [
        ul(
          ['Relire une modification avant de l\'appliquer : seules les lignes changées comptent.'],
          ['Comparer la configuration de deux ', t('serveurs', 'client-serveur'), ' censés être identiques (dérive de configuration).'],
          ['Après un incident, comparer un fichier à sa sauvegarde ou à la version du paquet.'],
          ['Vérifier qu\'un fichier n\'a pas été modifié par un tiers.'],
        ),
        p('Pour un seul fichier volumineux ou une arborescence entière, la commande ', c('diff'), ' reste l\'outil de référence ; le ', go('diff', 'comparateur'), ' sert à lire confortablement un extrait.'),
      ],
    },
    {
      id: 'lcs-principe',
      title: 'Comment on calcule une différence',
      summary: 'La plus longue sous-séquence commune (LCS) : ce qui ne bouge pas, le reste est ajouté ou supprimé.',
      keywords: ['lcs', 'algorithme', 'sous-séquence', 'myers'],
      blocks: [
        p('Le principe : trouver la plus longue suite de lignes présentes dans les deux textes, dans le même ordre (LCS, Longest Common Subsequence). Ces lignes sont « inchangées » ; les autres lignes du texte d\'origine sont supprimées (-), celles du texte modifié sont ajoutées (+).'),
        p('Une ligne modifiée apparaît donc comme une suppression suivie d\'un ajout : la comparaison travaille ligne par ligne, pas caractère par caractère.'),
        p('Le calcul remplit un tableau de n × m cases (lignes avant × lignes après). Les lignes communes au début et à la fin sont écartées d\'abord : comparer deux fichiers de configuration presque identiques reste instantané. GNU ', t('diff'), ' et git utilisent un algorithme plus économe (Myers) qui donne le même type de résultat.'),
      ],
    },
    {
      id: 'format-unifie',
      title: 'Lire le format unifié (diff -u)',
      summary: 'En-têtes ---/+++, blocs @@ et lignes préfixées par -, + ou une espace.',
      keywords: ['diff -u', 'hunk', '@@', 'patch', 'git diff'],
      blocks: [
        code('Exemple de sortie', '--- avant\n+++ après\n@@ -1,4 +1,4 @@\n Port 22\n-PermitRootLogin yes\n+PermitRootLogin no\n UsePAM yes'),
        ul(
          [c('---'), ' et ', c('+++'), ' nomment le texte d\'origine et le texte modifié.'],
          [c('@@ -1,4 +1,4 @@'), ' ouvre un bloc : dans l\'origine, 4 lignes à partir de la ligne 1 ; dans le modifié, 4 lignes à partir de la ligne 1.'],
          ['Une ligne commençant par une espace est du contexte (inchangée), ', c('-'), ' une suppression, ', c('+'), ' un ajout.'],
        ),
        p('C\'est le format du ', t('diff', 'diff'), ' de git et de la commande ', c('patch'), ', qui sait l\'appliquer : ', c('patch fichier < modification.diff'), '.'),
      ],
    },
    {
      id: 'espaces-fins-ligne',
      title: 'Espaces de fin de ligne et fins de ligne Windows',
      summary: 'Les différences invisibles qui faussent une comparaison.',
      keywords: ['crlf', 'lf', 'dos2unix', 'espace', 'tabulation', 'bad interpreter'],
      blocks: [
        p('Deux lignes qui semblent identiques peuvent différer par un espace ou une tabulation en fin de ligne, souvent ajoutés par un copier-coller depuis un ', t('terminal', 'cli'), '. L\'option « Ignorer les espaces de fin de ligne » les neutralise, comme ', c('diff -Z'), '.'),
        p('Windows termine les lignes par deux caractères (CR LF), Linux par un seul (LF). Un script écrit sous Windows échoue sous Linux avec « bad interpreter » : le système cherche un programme nommé « bash\\r ». Le comparateur signale ces fins de ligne ; ', c('dos2unix script.sh'), ' les convertit.'),
        code('Repérer les fins de ligne Windows (lecture seule)', 'file script.sh\ngrep -c $\'\\r\' script.sh'),
        p(c('file'), ' affiche « with CRLF line terminators » ; ', c('grep -c'), ' compte les lignes qui contiennent un retour chariot.'),
      ],
    },
    {
      id: 'diff-commandes',
      title: 'Comparer en ligne de commande',
      summary: 'diff, git diff --no-index, et les équivalents Windows.',
      keywords: ['diff', 'git diff', 'compare-object', 'fc', 'windows'],
      blocks: [
        code('Linux', 'diff -u /etc/ssh/sshd_config.bak /etc/ssh/sshd_config\ngit diff --no-index fichier1 fichier2'),
        p(c('-u'), ' produit le ', t('format unifié', 'diff'), ' ; ', c('git diff --no-index'), ' compare deux fichiers hors de tout dépôt, avec des couleurs.'),
        code('Windows (PowerShell)', 'Compare-Object (Get-Content avant.txt) (Get-Content apres.txt)\nfc.exe /n avant.txt apres.txt'),
        p(c('Compare-Object'), ' liste les lignes propres à chaque fichier (', c('<='), ' : seulement dans le premier) ; ', c('fc.exe /n'), ' affiche les blocs différents avec leurs numéros de ligne.'),
      ],
    },
  ],
};

/* ================================================================== */
/* SSH                                                                  */
/* ================================================================== */

export const SSH: DocChapter = {
  id: 'ssh-cles',
  title: 'SSH : clés, authorized_keys et durcissement de sshd',
  intro: 'Remplacer le mot de passe par une paire de clés, puis fermer les portes inutiles du serveur SSH.',
  tool: 'ssh',
  sections: [
    {
      id: 'cles-ssh',
      title: 'Pourquoi une paire de clés plutôt qu\'un mot de passe',
      summary: 'La clé privée ne quitte jamais votre poste ; le serveur ne garde que la clé publique.',
      keywords: ['clé privée', 'clé publique', 'mot de passe', 'brute force'],
      blocks: [
        p('Avec un mot de passe, le secret traverse le réseau (chiffré) et le ', t('serveur', 'client-serveur'), ' peut être attaqué par ', t('force brute', 'brute-force'), ' : des robots essaient des milliers de combinaisons par heure sur tout ', t('port'), ' ', t('SSH', 'ssh'), ' exposé.'),
        p('Avec une paire de clés (', t('clé publique et clé privée', 'cle-publique'), '), la clé privée reste sur votre poste. Le serveur connaît seulement la clé publique, inscrite dans ', c('~/.ssh/authorized_keys'), '. À la connexion, il envoie un défi que seule la clé privée sait ', t('signer', 'signature'), ' : aucun secret ne transite, et rien n\'est devinable.'),
        callout('ok', 'Recommandation ANSSI', 'L\'ANSSI recommande l\'', t('authentification'), ' par clé et la désactivation de l\'authentification par mot de passe sur les serveurs exposés (« Recommandations pour un usage sécurisé d\'(Open)SSH »).'),
      ],
    },
    {
      id: 'types-cles',
      title: 'Choisir le type de clé et protéger la clé privée',
      summary: 'Ed25519 par défaut ; une phrase de passe et une dérivation lente pour la clé privée.',
      keywords: ['ed25519', 'rsa', 'ecdsa', 'ssh-keygen', 'phrase de passe', 'kdf', 'ssh-agent'],
      blocks: [
        table('Types de clés', ['Type', 'Option', 'Quand l\'utiliser'], [
          [[t('Ed25519', 'ed25519')], [c('-t ed25519')], 'Par défaut : courte, rapide, sans paramètre à choisir'],
          ['ECDSA', [c('-t ecdsa -b 521')], 'Équipement qui refuse Ed25519 ; repose sur les courbes du NIST'],
          ['RSA', [c('-t rsa -b 4096')], [t('Serveurs', 'client-serveur'), ' anciens (OpenSSH antérieur à 6.5) uniquement']],
        ]),
        p('La ', t('clé privée', 'cle-publique'), ' est ', t('chiffrée', 'chiffrement'), ' sur le disque par une phrase de passe. ', c(`-a ${KDF_DEFAULT}`), ' fixe le nombre de tours de dérivation (KDF, fonction qui ralentit volontairement chaque essai) : si la clé est volée, chaque tentative de phrase de passe coûte plus cher à l\'attaquant.'),
        p('Pour ne pas retaper la phrase de passe à chaque connexion : ', c('ssh-agent'), ' la garde en mémoire le temps de la session (', c('ssh-add ~/.ssh/id_ed25519'), ').'),
      ],
    },
    {
      id: 'authorized-keys',
      title: 'Installer la clé publique et régler les permissions',
      summary: 'ssh-copy-id, puis 700 sur ~/.ssh et 600 sur les fichiers sensibles.',
      keywords: ['authorized_keys', 'ssh-copy-id', '700', '600', 'strictmodes', 'permission'],
      blocks: [
        p(c('ssh-copy-id'), ' ajoute votre ', t('clé publique', 'cle-publique'), ' au fichier ', c('~/.ssh/authorized_keys'), ' du compte distant, en créant le répertoire si besoin. Sous Windows, où il n\'existe pas, l\'outil propose une commande PowerShell équivalente.'),
        p('sshd (le service ', t('SSH', 'ssh'), ' côté ', t('serveur', 'client-serveur'), ') vérifie les droits avant d\'utiliser une clé (directive StrictModes, active par défaut) : si ', c('~/.ssh'), ' ou ', c('authorized_keys'), ' est modifiable par d\'autres, la clé est ignorée SANS message explicite côté ', t('client', 'client-serveur'), '.'),
        table('Permissions attendues', ['Chemin', 'Mode', 'Raison'], [
          [[c('~/.ssh')], '700', 'Personne d\'autre ne peut y ajouter une clé'],
          [[c('~/.ssh/authorized_keys')], '600', 'Liste des clés autorisées, modifiable par le seul propriétaire'],
          [[c('~/.ssh/id_ed25519')], '600', 'Clé privée : ssh refuse de l\'utiliser si elle est lisible par d\'autres'],
          [[c('~/.ssh/id_ed25519.pub')], '644', 'Clé publique : peut être lue par tous'],
        ]),
        p('Voir aussi les ', go('chmod', 'permissions Unix'), ' pour la signification de ces modes.'),
      ],
    },
    {
      id: 'sshd-config-ordre',
      title: 'sshd_config : la première valeur l\'emporte',
      summary: 'Les fichiers de sshd_config.d sont lus avant le reste, dans l\'ordre alphabétique.',
      keywords: ['sshd_config', 'sshd_config.d', 'include', 'drop-in', 'cloud-init', 'sshd -t', 'sshd -T'],
      blocks: [
        p('Contrairement à la plupart des fichiers de configuration, pour sshd la PREMIÈRE valeur lue d\'un mot-clé gagne (page de manuel sshd_config(5)). Sur Debian, Ubuntu et Red Hat récents, ', c('/etc/ssh/sshd_config'), ' commence par ', c('Include /etc/ssh/sshd_config.d/*.conf'), ' : ces fichiers sont lus en premier, dans l\'ordre alphabétique.'),
        callout('warning', 'Piège de 50-cloud-init.conf', 'Sur Ubuntu dans le cloud, ', c('50-cloud-init.conf'), ' contient souvent ', c('PasswordAuthentication yes'), '. Un fichier ', c('99-hardening.conf'), ' est lu APRÈS lui : son ', c('PasswordAuthentication no'), ' est ignoré. Nommez votre fichier ', c('00-hardening.conf'), ' pour qu\'il passe en premier.'),
        code('Vérifier la syntaxe, puis la configuration effective', 'sudo sshd -t\nsudo sshd -T | grep -Ei \'^(permitrootlogin|passwordauthentication|allowusers)\''),
        p(c('sshd -t'), ' teste la syntaxe sans rien appliquer ; ', c('sshd -T'), ' affiche les valeurs réellement retenues après lecture de tous les fichiers : c\'est la seule vérification fiable.'),
      ],
    },
    {
      id: 'durcissement-sshd',
      title: 'Les directives de durcissement',
      summary: 'Ce que fait chaque ligne du fichier généré.',
      keywords: ['permitrootlogin', 'passwordauthentication', 'maxauthtries', 'allowusers', 'disableforwarding', 'anssi'],
      blocks: [
        table('Directives principales', ['Directive', 'Effet'], [
          [[c('PermitRootLogin no')], ['Pas de connexion directe en ', t('root', 'sudo'), ' : on se connecte avec son compte, puis sudo (traçabilité)']],
          [[c('PasswordAuthentication no'), ', ', c('KbdInteractiveAuthentication no')], 'Plus de mot de passe : clés uniquement'],
          [[c('AuthenticationMethods publickey')], 'Exige une clé, quelle que soit la configuration du reste'],
          [[c('MaxAuthTries 3')], ['Coupe la connexion après 3 essais (chaque clé présentée par l\'agent ', t('SSH', 'ssh'), ' compte)']],
          [[c('AllowUsers admin deploy')], 'Liste blanche des comptes autorisés ; tous les autres sont refusés'],
          [[c('LoginGraceTime 30')], ['Délai pour s\'', t('authentifier', 'authentification'), ', en secondes']],
          [[c('DisableForwarding yes')], 'Interdit tunnels, X11 et redirection d\'agent (OpenSSH 7.4 et suivants)'],
          [[c('LogLevel VERBOSE')], ['Journalise l\'', t('empreinte', 'hash'), ' de la clé utilisée à chaque connexion']],
        ]),
        p('Changer de ', t('port'), ' réduit le bruit des robots dans les journaux mais n\'est pas une protection : un balayage le retrouve en quelques secondes. Le vrai filtrage se fait au ', go('firewall', 'pare-feu'), ', en limitant SSH aux réseaux d\'administration.'),
      ],
    },
    {
      id: 'ne-pas-se-couper',
      title: 'Appliquer sans se couper l\'accès',
      summary: 'Session de secours ouverte, test de syntaxe, rechargement, test depuis un second terminal.',
      keywords: ['verrouillage', 'lockout', 'reload', 'session de secours'],
      blocks: [
        ol(
          ['Vérifier que la connexion par clé fonctionne AVANT de désactiver les mots de passe : ', c('ssh -o PasswordAuthentication=no compte@serveur'), '.'],
          ['Garder une session ouverte pendant toute la manipulation : une session établie survit au rechargement de sshd.'],
          ['Tester la syntaxe (', c('sudo sshd -t'), '), puis recharger (', c('sudo systemctl reload ssh'), ', ou ', c('sshd'), ' sur Red Hat).'],
          ['Ouvrir une NOUVELLE connexion depuis un second ', t('terminal', 'cli'), '. Si elle échoue, corriger depuis la session de secours.'],
        ),
        callout('danger', 'Compte absent d\'AllowUsers', 'Si votre propre compte ne figure pas dans AllowUsers, vous serez refusé dès la prochaine connexion. L\'outil le vérifie à partir du champ « Compte avec lequel vous vous connectez ».'),
      ],
    },
  ],
};

/* ================================================================== */
/* Secrets et entropie                                                 */
/* ================================================================== */

export const SECRETS: DocChapter = {
  id: 'secrets-entropie',
  title: 'Secrets, aléa et entropie',
  intro: 'Mesurer la solidité d\'un secret en bits, et la produire avec un vrai générateur aléatoire.',
  tool: 'secrets',
  sections: [
    {
      id: 'entropie-bits',
      title: 'L\'entropie, mesure de l\'imprévisibilité',
      summary: 'n bits d\'entropie = 2ⁿ possibilités à essayer.',
      keywords: ['entropie', 'bits', 'log2', 'combinaisons', 'force brute'],
      blocks: [
        p('L\'', t('entropie'), ' d\'un secret tiré au hasard vaut log₂ du nombre de secrets possibles. Un caractère tiré parmi 26 lettres apporte log₂(26) ≈ 4,7 ', t('bits', 'bit'), ' ; un mot de passe de L caractères tirés parmi N symboles en vaut L × log₂(N).'),
        table('Ordres de grandeur', ['Secret', 'Calcul', 'Entropie'], [
          ['Code PIN de 4 chiffres', '4 × log₂(10)', '≈ 13 bits'],
          ['8 caractères parmi 95 (tout le clavier)', '8 × log₂(95)', '≈ 53 bits'],
          ['6 mots parmi 7776 (Diceware anglais)', '6 × log₂(7776)', '≈ 78 bits'],
          ['20 caractères parmi 90', '20 × log₂(90)', '≈ 130 bits'],
          [['Clé aléatoire de 32 ', t('octets', 'octet')], '256 bits tirés', '256 bits'],
        ]),
        p('Chaque bit supplémentaire double le travail d\'une attaque par ', t('force brute', 'brute-force'), '. À un milliard d\'essais par seconde, 53 bits tombent en quelques jours, 80 bits demandent des dizaines de millions d\'années.'),
        callout('warning', 'Valable pour un secret TIRÉ au hasard', 'Un humain qui « invente » choisit des mots, des dates, des substitutions prévisibles (a vers @). Son mot de passe a bien moins d\'entropie que la formule ne l\'indique : les outils de cassage testent ces habitudes en premier.'),
      ],
    },
    {
      id: 'vrai-hasard',
      title: 'Un vrai générateur aléatoire, sans biais',
      summary: 'crypto.getRandomValues plutôt que Math.random, et le rejet du biais modulo.',
      keywords: ['csprng', 'math.random', 'getrandomvalues', 'biais modulo', 'aléatoire'],
      blocks: [
        p(c('Math.random'), ' (JavaScript) ou ', c('rand'), ' (C) sont des générateurs rapides mais PRÉVISIBLES : quelques sorties observées suffisent à deviner les suivantes. Pour un secret, il faut un générateur cryptographique (CSPRNG), alimenté par l\'aléa du système : ', c('crypto.getRandomValues'), ' dans le navigateur, ', c('/dev/urandom'), ' sous Linux.'),
        p('Second piège : le biais modulo. Tirer un nombre sur 32 ', t('bits', 'bit'), ' puis garder « reste de la division par 62 » favorise légèrement les premiers caractères, car 2³² n\'est pas un multiple de 62. La parade : rejeter les tirages situés au-delà du plus grand multiple de 62, et recommencer. C\'est ce que fait le générateur de cette application.'),
        code('Équivalents en ligne de commande', 'openssl rand -base64 32\nhead -c 32 /dev/urandom | base64'),
        p('Les deux produisent 32 ', t('octets', 'octet'), ' aléatoires (256 bits) encodés en ', t('Base64', 'base64'), '. ', c('openssl rand'), ' est un outil tiers mais présent sur presque toutes les distributions ; ', c('head -c 32'), ' lit exactement 32 octets.'),
      ],
    },
    {
      id: 'mots-de-passe-phrases',
      title: 'Mot de passe ou phrase de passe',
      summary: 'Des mots tirés au hasard : plus faciles à retenir pour la même entropie.',
      keywords: ['passphrase', 'diceware', 'phrase de passe', 'anssi', 'mémorisable'],
      blocks: [
        p('Une phrase de passe assemble des mots TIRÉS AU HASARD dans une liste (méthode Diceware). Cette application utilise ', String(WORDLIST.length), ' mots français courts : chaque mot apporte log₂(', String(WORDLIST.length), ') ≈ ', WORD_BITS, ' ', t('bits', 'bit'), '. Six mots donnent environ 62 bits, huit mots environ 83 bits, et se retiennent bien mieux que 14 caractères aléatoires.'),
        table('Repères de force selon l\'entropie (en bits)', ['Niveau', 'Seuil', 'Usage'], [
          ['Très faible', `moins de ${STRENGTH_THRESHOLDS.faible} bits`, 'À éviter, sauf code temporaire avec blocage après quelques essais'],
          ['Faible', `${STRENGTH_THRESHOLDS.faible} à ${STRENGTH_THRESHOLDS.moyen} bits`, 'Compte peu sensible, protégé par un blocage des essais'],
          ['Moyen', `${STRENGTH_THRESHOLDS.moyen} à ${STRENGTH_THRESHOLDS.fort} bits`, ['Compte d\'administration, coffre-fort, clé ', t('chiffrée', 'chiffrement')]],
          ['Fort', `${STRENGTH_THRESHOLDS.fort} bits et plus`, 'Secret qui peut être attaqué hors ligne sans limite d\'essais'],
        ]),
        p('Ces repères s\'inspirent de la recommandation de l\'ANSSI relative à l\'', t('authentification'), ' multifacteur et aux mots de passe (2021). Une majuscule initiale ou un chiffre « imposé » n\'ajoutent presque rien : seule la part tirée au hasard compte.'),
      ],
    },
    {
      id: 'cles-techniques',
      title: 'Clés techniques : jetons, secrets d\'API, clés HMAC',
      summary: '128 ou 256 bits d\'aléa brut ; l\'encodage ne change pas l\'entropie.',
      keywords: ['clé', 'jeton', 'api', 'hmac', 'secret', 'base64url', 'hex'],
      blocks: [
        p('Un secret lu par une machine n\'a pas besoin d\'être mémorisable : on tire directement des ', t('octets', 'octet'), ' aléatoires. 128 bits (16 octets) suffisent contre la ', t('force brute', 'brute-force'), ' ; 256 bits (32 octets) sont la norme pour une clé ', t('HMAC', 'hmac'), ' ou un ', t('jeton'), ' d\'', t('API', 'api'), '.'),
        table('Même secret de 256 bits, trois encodages', ['Encodage', 'Longueur', 'Usage'], [
          [[t('Hexadécimal', 'hexadecimal')], '64 caractères', 'Fichiers de configuration, journaux'],
          [[t('Base64', 'base64')], '44 caractères', 'Échanges binaires, PEM'],
          [[t('Base64URL', 'base64url')], '43 caractères', 'URL, en-têtes, fichier .env : ni +, ni /, ni ='],
        ]),
        p('L\'encodage change la longueur affichée, pas la solidité : 64 caractères hexadécimaux ne valent pas plus que 43 caractères Base64URL. Voir l\'outil ', go('encoding', 'Encodage / Hachage'), ' pour passer de l\'un à l\'autre.'),
      ],
    },
    {
      id: 'uuid-identifiant',
      title: 'UUID : un identifiant, pas un secret',
      summary: 'Les versions, et ce qu\'un UUID révèle.',
      keywords: ['uuid', 'guid', 'v4', 'v7', 'identifiant', 'rfc 9562'],
      blocks: [
        p('Un ', t('UUID', 'uuid'), ' identifie un objet (une commande, un fichier, une machine virtuelle) sans coordination entre ', t('serveurs', 'client-serveur'), '. La RFC 9562 (2024, qui remplace la RFC 4122) définit plusieurs versions :'),
        table('Versions courantes', ['Version', 'Contenu', 'Remarque'], [
          ['1', 'Date + identifiant de la machine', 'Révèle quand et parfois où il a été créé'],
          ['4', ['122 ', t('bits', 'bit'), ' aléatoires'], 'La plus répandue'],
          ['7', 'Date en millisecondes + aléa', 'Triable par date : idéale comme clé de base de données'],
        ]),
        callout('warning', 'Ne pas utiliser un UUID comme secret', 'Un UUID circule dans les URL, les journaux et les exports. Même en version 4, il n\'est pas conçu comme un secret : pour un lien de réinitialisation ou un ', t('jeton'), ' de session, utilisez une clé technique de 256 bits.'),
      ],
    },
    {
      id: 'conserver-secrets',
      title: 'Conserver et transmettre un secret',
      summary: 'Un coffre-fort de mots de passe, jamais un fichier en clair ni un dépôt git.',
      keywords: ['coffre-fort', 'keepassxc', 'gestionnaire de mots de passe', 'git', '.env', 'rotation'],
      blocks: [
        ul(
          ['Rangez les secrets dans un gestionnaire de mots de passe (coffre-fort chiffré), comme KeePassXC (logiciel libre et hors ligne) ou celui imposé par votre entreprise. Comme pour tout outil tiers, vérifiez sa provenance (site officiel ou paquet de la distribution).'],
          ['Jamais dans un dépôt git, même privé : l\'historique garde tout, même après suppression. Un fichier ', c('.env'), ' doit figurer dans ', c('.gitignore'), ' et avoir le mode 600.'],
          ['Transmettez un secret par un canal différent de celui qui transporte l\'identifiant (le compte par messagerie, le mot de passe par téléphone).'],
          ['Prévoyez la rotation : changez un secret dès qu\'il a pu être exposé (départ d\'un collaborateur, fuite, capture d\'écran partagée).'],
        ),
        callout('danger', 'Secrets d\'entreprise', 'Ne collez jamais un secret de production dans un outil, en ligne ou non, en dehors du coffre-fort prévu. L\'analyseur de cette page est local, mais un secret affiché à l\'écran ou passé par le presse-papiers est déjà un secret exposé.'),
      ],
    },
  ],
};
