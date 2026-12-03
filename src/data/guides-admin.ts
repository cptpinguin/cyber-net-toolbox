/**
 * Modes d'emploi des modules d'administration et de cryptographie, sur le
 * même plan en six sections que guides.ts. Les libellés entre guillemets
 * reprennent exactement ceux des vues (src/tools/<outil>/view.ts) : les
 * modifier ensemble.
 */
import { CHECK_COMMANDS } from '../tools/lvm/lvm';
import { MAX_LINES } from '../tools/diff/diff';
import { MAX_MATCHES, MAX_TEXT_LENGTH, TIME_BUDGET_MS } from '../tools/regex/regex';
import { LIBRARY } from '../tools/regex/library';
import { PASSWORD_LENGTH, PASSPHRASE_WORDS, SYMBOLS } from '../tools/secrets/secrets';
import { WORDLIST } from '../tools/secrets/wordlist';
import { KDF_MAX, KDF_MIN, MAX_AUTH_TRIES_RANGE } from '../tools/ssh/ssh';
import { b, c, callout, code, go, ol, p, t, table, ul } from './build';
import type { DocChapter } from './model';

const NUMBER = new Intl.NumberFormat('fr-FR');

/* ================================================================== */
/* Permissions chmod                                                   */
/* ================================================================== */

export const CHMOD_GUIDE: DocChapter = {
  id: 'guide-chmod',
  title: 'Mode d\'emploi : Permissions chmod',
  intro: 'Cocher des droits, lire leur traduction en chiffres et en lettres, obtenir la commande prête à coller.',
  tool: 'chmod',
  sections: [
    {
      id: 'chmod-role',
      title: 'À quoi sert l\'outil',
      summary: 'Traduire des droits entre cases à cocher, octal et symbolique, et repérer les réglages dangereux.',
      keywords: ['calculateur', 'chmod', 'octal', 'umask'],
      blocks: [
        p('Le calculateur convertit des droits Unix dans les trois écritures courantes (cases à cocher, octale ', c('755'), ', symbolique ', c('rwxr-xr-x'), '), génère la commande ', t('chmod'), ' correspondante et explique les risques. Un second calculateur donne les droits par défaut produits par un ', t('umask'), '.'),
        ul(
          ['comprendre la sortie de ', c('ls -l'), ' d\'un fichier ;'],
          ['préparer la commande pour une ', t('clé privée', 'cle-publique'), ', un script ou un répertoire partagé ;'],
          ['vérifier qu\'un mode proposé dans un tutoriel n\'est pas dangereux (777, ', t('SUID', 'suid'), ').'],
        ),
        callout('info', 'Ce qu\'il ne fait pas', 'Il ne lit ni ne modifie aucun fichier : il produit une commande que vous relisez et exécutez vous-même. Il ne gère pas les ', t('ACL', 'acl'), ' POSIX (setfacl), qui s\'ajoutent aux droits classiques.'),
      ],
    },
    {
      id: 'chmod-avant',
      title: 'Avant de commencer : lire les droits actuels',
      summary: 'ls -l ou stat sous Linux ; icacls sous Windows, qui suit un autre modèle.',
      keywords: ['ls -l', 'stat', 'icacls', 'windows'],
      blocks: [
        code('Linux : droits actuels (lecture seule)', 'ls -l /srv/app/deploy.sh\nstat -c \'%a %A %U:%G %n\' /srv/app/deploy.sh'),
        p(c('stat -c'), ' choisit le format : ', c('%a'), ' le mode octal, ', c('%A'), ' le mode lisible, ', c('%U:%G'), ' propriétaire et groupe, ', c('%n'), ' le nom. Recopiez l\'une ou l\'autre écriture dans l\'outil.'),
        p('Windows (NTFS) n\'utilise pas ce modèle mais des listes de contrôle d\'accès, consultables avec ', c('icacls C:\\chemin'), ' : l\'outil ne s\'applique qu\'aux systèmes Linux et Unix, y compris WSL.'),
      ],
    },
    {
      id: 'chmod-ecran',
      title: 'L\'écran, zone par zone',
      summary: 'Grille des droits, bits spéciaux, notations, commandes et umask.',
      keywords: ['grille', 'cases', 'notation', 'chemin', 'récursif'],
      blocks: [
        p('L\'écran regroupe les droits classiques, les ', t('bits', 'bit'), ' spéciaux et un calculateur de ', t('umask'), '.'),
        table('Zones de l\'écran', ['Zone', 'Rôle'], [
          ['« Droits »', 'Une ligne par catégorie (« Propriétaire (u) », « Groupe (g) », « Autres (o) »), une colonne par droit (« Lecture (r) », « Écriture (w) », « Exécution (x) ») ; la colonne « Chiffre » montre la somme'],
          ['« Bits spéciaux »', '« SUID (4000) », « SGID (2000) », « Sticky bit (1000) »'],
          ['« Notation octale »', '3 ou 4 chiffres ; modifiable, les cases suivent'],
          ['« Notation symbolique »', 'Telle qu\'affichée par ls -l, avec ou sans le type en tête (-rwxr-xr-x)'],
          ['« Chemin cible » et « Récursif (-R) »', 'Le fichier ou répertoire de la commande générée'],
          ['« Calculateur umask »', 'Champ « umask » : droits par défaut des nouveaux fichiers et répertoires'],
        ]),
        p('Les trois écritures sont synchronisées dans les deux sens : cochez une case, tapez un chiffre ou collez une chaîne ', c('rwx'), ', les autres se mettent à jour. Une saisie invalide est signalée sans effacer le reste.'),
      ],
    },
    {
      id: 'chmod-resultats',
      title: 'Lire les résultats',
      summary: 'Trois commandes et une analyse de sécurité classée par gravité.',
      keywords: ['commande', 'stat', 'analyse', 'alerte', '777'],
      blocks: [
        ul(
          [b('« Commande chmod (octale) »'), ' et ', b('« Commande chmod (symbolique) »'), ' : deux écritures équivalentes ; ', c('--'), ' empêche un nom commençant par un tiret d\'être lu comme une option.'],
          [b('« Vérification (stat) »'), ' : la commande à lancer après coup pour constater le résultat.'],
          [b('« Analyse de sécurité »'), ' : « Critique » pour 777 ou l\'écriture par les autres sans ', t('sticky bit', 'sticky-bit'), ', « Attention » pour ', t('SUID', 'suid'), ' ou ', t('SGID', 'sgid'), ', « Conforme » pour un mode privé (600, 700).'],
        ),
        p('Pour le ', t('umask'), ', dans le « Calculateur umask », les lignes « Nouveau fichier (0666 ET NON umask) » et « Nouveau répertoire (0777 ET NON umask) » donnent les modes obtenus. Quand la soustraction naïve donnerait un autre résultat, un message l\'explique.'),
      ],
    },
    {
      id: 'chmod-utiliser',
      title: 'Appliquer, vérifier, annuler',
      summary: 'Noter l\'ancien mode, appliquer, vérifier avec stat.',
      keywords: ['appliquer', 'annuler', 'sudo', 'restaurer'],
      blocks: [
        ol(
          ['Notez le mode actuel (', c('stat -c %a fichier'), ') : c\'est votre retour arrière.'],
          ['Copiez la commande ; préfixez-la de ', t('sudo'), ' seulement si le fichier ne vous appartient pas.'],
          ['Lancez la commande de « Vérification (stat) ».'],
          ['Pour annuler : ', c('chmod ANCIEN_MODE -- fichier'), '.'],
        ),
        callout('warning', 'Récursif (-R)', 'Avec -R, fichiers et répertoires reçoivent le même mode : un 755 rend tous les fichiers exécutables. Préférez ', c('find … -type d'), ' et ', c('find … -type f'), ' séparément, ou la lettre X majuscule (', c('u=rwX'), '), que l\'outil rappelle quand la case est cochée. Pour sauvegarder les droits d\'une arborescence avant : ', c('getfacl -R dossier > droits.acl'), ', puis ', c('setfacl --restore=droits.acl'), '.'),
      ],
    },
    {
      id: 'chmod-fonctionnement',
      title: 'Comment ça marche',
      summary: 'Un entier de 12 bits et quelques opérations logiques.',
      keywords: ['bits', 'octal', 'calcul', 'et non'],
      blocks: [
        ul(
          ['Le mode est un entier de 12 ', t('bits', 'bit'), ' : 3 bits spéciaux puis 3 × 3 bits rwx. Chaque case cochée met un bit à 1.'],
          ['La notation octale écrit cet entier en base 8 : un chiffre par groupe de 3 bits.'],
          ['Le ', t('umask'), ' est appliqué par un ET NON logique : mode = 0666 ET (NON umask), exactement comme le noyau Linux.'],
          ['Le chemin n\'est accepté que s\'il ne contient aucun caractère interprété par le ', t('shell', 'cli'), ' : la commande se colle sans risque. Un nom avec espaces est refusé plutôt que modifié.'],
        ),
      ],
    },
  ],
};

/* ================================================================== */
/* Stockage LVM                                                        */
/* ================================================================== */

export const LVM_GUIDE: DocChapter = {
  id: 'guide-lvm',
  title: 'Mode d\'emploi : Stockage LVM',
  intro: 'Choisir une opération, remplir quelques champs, obtenir les commandes étape par étape avec leurs avertissements.',
  tool: 'lvm',
  sections: [
    {
      id: 'lvm-role',
      title: 'À quoi sert l\'outil',
      summary: 'Générer la séquence de commandes pour créer, étendre ou réduire un volume.',
      keywords: ['lvm', 'générateur', 'volume', 'commandes'],
      blocks: [
        p('L\'outil produit, pour trois opérations courantes sur ', t('LVM', 'lvm'), ', la suite complète de commandes avec une explication par étape : préparation du disque, création du ', t('VG', 'vg'), ' et du ', t('LV', 'lv'), ', formatage, montage permanent, ou agrandissement et réduction.'),
        callout('info', 'Ce qu\'il ne fait pas', 'Il n\'interroge pas votre machine : il ne connaît ni vos disques ni l\'espace libre. Les commandes de contrôle (lecture seule) sont là pour que VOUS vérifiiez ces points avant d\'exécuter quoi que ce soit.'),
      ],
    },
    {
      id: 'lvm-avant',
      title: 'Avant de commencer : faire l\'inventaire',
      summary: 'Identifier le bon disque et l\'état actuel, sans rien modifier.',
      keywords: ['lsblk', 'pvs', 'vgs', 'lvs', 'inventaire'],
      blocks: [
        code('Inventaire du stockage (lecture seule)', CHECK_COMMANDS.join('\n')),
        p(c('lsblk -f'), ' affiche les disques, leurs partitions et leurs systèmes de fichiers : un disque neuf n\'a ni partition ni type. ', c('pvs'), ', ', c('vgs'), ' et ', c('lvs'), ' résument les trois couches ', t('LVM', 'lvm'), ' ; la colonne VFree de ', c('vgs'), ' indique l\'espace encore disponible.'),
        callout('danger', 'Le bon disque', 'Les noms ', c('/dev/sdb'), ' ou ', c('/dev/nvme1n1'), ' peuvent changer d\'un démarrage à l\'autre. Vérifiez la taille et l\'absence de système de fichiers avec ', c('lsblk -f'), ' juste avant d\'exécuter pvcreate.'),
      ],
    },
    {
      id: 'lvm-ecran',
      title: 'L\'écran, champ par champ',
      summary: 'Une opération, puis les champs utiles à cette opération.',
      keywords: ['opération', 'taille', 'point de montage', 'système de fichiers'],
      blocks: [
        p('Les champs reprennent les trois couches de ', t('LVM', 'lvm'), ' : ', t('PV', 'pv'), ', ', t('VG', 'vg'), ' et ', t('LV', 'lv'), '.'),
        table('Champs', ['Champ', 'Contenu'], [
          ['« Opération »', '« Créer un volume », « Étendre un volume » ou « Réduire un volume »'],
          ['« Disque ou partition (PV) »', ['Disque à intégrer, sous ', c('/dev'), ' (création, ou extension avec ajout de disque)']],
          ['« Ajouter un nouveau disque »', 'Extension seulement : à cocher quand le VG n\'a plus assez d\'espace libre'],
          ['« Groupe de volumes (VG) » et « Volume logique (LV) »', 'Noms LVM : lettres, chiffres, + _ . - sans tiret initial'],
          ['« Taille »', ['Création : taille du volume ; extension : quantité AJOUTÉE ; réduction : taille FINALE. Unités M, G, T, ou ', c('100%FREE'), ' (création et extension)']],
          ['« Système de fichiers »', [t('ext4'), ' ou ', t('XFS', 'xfs'), ' (masqué en extension : la commande s\'adapte seule)']],
          ['« Point de montage »', 'Répertoire où le volume est ou sera accessible'],
        ]),
        p('L\'aide sous le champ « Taille » change selon l\'opération : c\'est la confusion la plus fréquente, et la plus coûteuse en réduction.'),
      ],
    },
    {
      id: 'lvm-resultats',
      title: 'Lire les résultats',
      summary: 'Avertissements bloquants, étapes numérotées, contrôles.',
      keywords: ['étapes', 'avertissement', 'contrôles', 'copier'],
      blocks: [
        ul(
          [b('« À lire avant d\'exécuter »'), ' (encadré rouge) : effacement par pvcreate, risque de perte en réduction, impossibilité de réduire ', t('XFS', 'xfs'), '.'],
          [b('« Étapes »'), ' : un bloc de commandes par étape, chacune expliquée en dessous. « Copier toutes les étapes » copie l\'ensemble, titres en commentaires.'],
          [b('« Contrôles »'), ' : « Contrôles avant et après (lecture seule) », à lancer avant de commencer et après la dernière étape.'],
        ),
        p('Des avertissements orange complètent : disque probablement système (', c('/dev/sda'), ', ', c('/dev/nvme0n1'), '), absence de réserve avec ', c('100%FREE'), ', oubli de l\'option ', c('-r'), '.'),
      ],
    },
    {
      id: 'lvm-utiliser',
      title: 'Appliquer, vérifier, annuler',
      summary: 'Étape par étape, en contrôlant après chacune.',
      keywords: ['exécuter', 'sauvegarde', 'fstab', 'retour arrière'],
      blocks: [
        ol(
          ['Exécutez les étapes UNE PAR UNE, pas tout le bloc d\'un coup : lisez la sortie de chaque commande avant la suivante.'],
          ['Après le montage, vérifiez ', c('df -hT'), ' et, pour fstab, ', c('sudo findmnt --verify'), '.'],
          ['Pour annuler une création : démonter, retirer la ligne de ', c('/etc/fstab'), ' (la copie ', c('fstab.bak'), ' est faite par l\'étape 6), puis ', c('lvremove'), ', ', c('vgremove'), ', ', c('pvremove'), '.'],
        ),
        callout('danger', 'Pas d\'annulation possible', 'Un agrandissement ne se défait qu\'en réduisant, et une réduction ratée ne se répare pas : seule la sauvegarde vous protège. Testez d\'abord sur une machine virtuelle.'),
      ],
    },
    {
      id: 'lvm-fonctionnement',
      title: 'Comment ça marche',
      summary: 'Validation stricte des champs, puis un modèle de commandes par opération.',
      keywords: ['validation', 'modèle', 'lvresize', 'lvreduce'],
      blocks: [
        ul(
          ['Chaque champ est validé par une liste blanche : noms conformes aux règles de lvm(8), chemins sous ', c('/dev'), ', tailles au format LVM. Une valeur invalide est refusée, jamais corrigée en silence.'],
          ['L\'extension utilise ', c('lvresize -r -L +taille'), ' ; la réduction ', c('lvreduce -r -L taille'), ' qui vérifie et réduit le système de fichiers avant le volume.'],
          ['Pour ', t('XFS', 'xfs'), ', la réduction est remplacée par la seule procédure possible : sauvegarde xfsdump, recréation, restauration xfsrestore.'],
          ['La ligne fstab désigne le volume par son ', t('UUID', 'uuid'), ', lu par ', c('blkid'), ' au moment de l\'exécution.'],
        ),
      ],
    },
  ],
};

/* ================================================================== */
/* Regex / Logs                                                        */
/* ================================================================== */

export const REGEX_GUIDE: DocChapter = {
  id: 'guide-regex',
  title: 'Mode d\'emploi : Regex / Logs',
  intro: 'Tester un motif sur des lignes de journal, voir les correspondances surlignées, compter les valeurs et obtenir la commande grep.',
  tool: 'regex',
  sections: [
    {
      id: 'regex-role',
      title: 'À quoi sert l\'outil',
      summary: 'Mettre au point une regex sur un extrait, avant de l\'appliquer à un journal complet.',
      keywords: ['testeur', 'regex', 'grep', 'journaux'],
      blocks: [
        p('Le testeur applique une ', t('expression régulière', 'regex'), ' à un texte collé, surligne chaque correspondance, détaille les groupes capturés et compte les valeurs les plus fréquentes (par exemple les adresses qui échouent le plus en ', t('SSH', 'ssh'), '). Il traduit enfin le motif en commande ', c('grep'), ' pour le ', t('serveur', 'client-serveur'), '.'),
        callout('info', 'Ce qu\'il ne fait pas', 'Il ne lit aucun fichier du serveur et n\'analyse pas un journal de plusieurs gigaoctets : il travaille sur un extrait (', NUMBER.format(MAX_TEXT_LENGTH), ' caractères au plus). Pour le fichier complet, utilisez la commande grep proposée.'),
      ],
    },
    {
      id: 'regex-avant',
      title: 'Avant de commencer : extraire quelques lignes',
      summary: 'Copier un échantillon représentatif du journal.',
      keywords: ['tail', 'journalctl', 'extrait', 'get-content'],
      blocks: [
        code('Linux : 200 dernières lignes (lecture seule)', 'sudo tail -n 200 /var/log/auth.log\nsudo journalctl -u ssh -n 200 --no-pager'),
        code('Windows (PowerShell)', 'Get-Content C:\\logs\\access.log -Tail 200'),
        p(c('tail -n 200'), ' et ', c('-Tail 200'), ' affichent les 200 dernières lignes. Sans journal sous la main, le champ « Journal d\'exemple » charge un extrait fictif (auth.log, access.log, syslog).'),
        callout('warning', 'Données réelles', 'Un journal de production contient des adresses et des comptes : préférez un extrait anonymisé, et jamais de journal d\'entreprise dans un ticket public.'),
      ],
    },
    {
      id: 'regex-ecran',
      title: 'L\'écran, champ par champ',
      summary: 'Motif, drapeaux, texte, puis bibliothèque de motifs.',
      keywords: ['motif', 'drapeau', 'bibliothèque', 'exemple'],
      blocks: [
        p('Le motif (une ', t('expression régulière', 'regex'), ') se saisit dans le premier champ ; les autres règlent son application.'),
        table('Champs', ['Champ', 'Rôle'], [
          ['« Expression régulière »', 'Le motif, sans les barres obliques /…/'],
          ['« g (global) », « i (insensible à la casse) », « m (multiligne) »', 'Les drapeaux : toutes les correspondances, casse ignorée, ^ et $ par ligne'],
          ['« Journal d\'exemple »', 'Remplace le texte par un extrait fictif'],
          ['« Texte à analyser »', 'Les lignes sur lesquelles tester le motif'],
          ['« Fichier journal »', 'Chemin cité dans la commande grep générée'],
          ['« Bibliothèque de motifs »', `${LIBRARY.length} motifs prêts à l'emploi ; un clic charge motif, drapeaux et extrait`],
        ]),
        p('Le résultat se met à jour pendant la frappe, avec un court délai pour ne pas recalculer à chaque touche.'),
      ],
    },
    {
      id: 'regex-resultats',
      title: 'Lire les résultats',
      summary: 'Surlignage, groupes, fréquences, alertes de performance.',
      keywords: ['surlignage', 'groupes', 'fréquence', 'redos', 'alerte'],
      blocks: [
        ul(
          [b('« Correspondances »'), ' : nombre de correspondances et de lignes concernées, puis le texte avec chaque correspondance surlignée.'],
          [b('« Groupes capturés »'), ' : une ligne par correspondance (', NUMBER.format(100), ' premières), une colonne par groupe ; « (non capturé) » signale un groupe optionnel absent.'],
          [b('« Valeurs les plus fréquentes »'), ' : le palmarès des trois premiers groupes, l\'équivalent de ', c('sort | uniq -c | sort -rn'), '.'],
        ),
        p('Un message rouge « Exécution bloquée (risque de ', t('ReDoS', 'redos'), ') » signale des quantificateurs imbriqués : le motif n\'est pas exécuté, sauf si vous cochez « Exécuter malgré le risque ». Les messages orange signalent un coût élevé sans bloquer. Une recherche est arrêtée après ', `${TIME_BUDGET_MS} ms`, ' ou ', NUMBER.format(MAX_MATCHES), ' correspondances.'),
      ],
    },
    {
      id: 'regex-utiliser',
      title: 'Utiliser le résultat sur le serveur',
      summary: 'Copier la commande grep et l\'appliquer au vrai journal.',
      keywords: ['grep', 'uniq', 'sort', 'commande', 'serveur'],
      blocks: [
        p('Pour le ', t('terminal', 'cli'), ', la section « Équivalent en ligne de commande » propose deux blocs :'),
        ul(
          [b('« Filtrer le journal (grep) »'), ' : les lignes qui correspondent.'],
          [b('« Compter les valeurs (grep, sort, uniq) »'), ' : ', c('grep -o'), ' n\'affiche que la partie trouvée, ', c('sort | uniq -c'), ' compte les doublons, ', c('sort -rn | head'), ' garde les dix plus fréquents.'],
        ),
        p('Un message indique quand le motif a dû être traduit ou basculé en ', c('grep -P'), ' (PCRE, GNU grep uniquement). Sous Windows, l\'équivalent approximatif est ', c('Select-String -Pattern'), ', qui utilise la syntaxe .NET, proche de JavaScript.'),
      ],
    },
    {
      id: 'regex-fonctionnement',
      title: 'Comment ça marche',
      summary: 'Le moteur du navigateur, encadré par une analyse préalable et des limites.',
      keywords: ['moteur', 'analyse statique', 'limite', 'traduction'],
      blocks: [
        ol(
          ['Le motif est compilé par le moteur JavaScript du navigateur ; une erreur de syntaxe est affichée telle quelle.'],
          ['Une analyse statique recherche les constructions à risque de ', t('ReDoS', 'redos'), ' avant toute exécution. Le navigateur ne peut pas interrompre une ', t('regex', 'regex'), ' en cours : la prévention est la seule protection.'],
          ['L\'exécution s\'arrête au-delà du budget de temps ou du nombre maximal de correspondances.'],
          ['La traduction grep réécrit les classes (', c('\\d'), ' en ', c('[0-9]'), ') et refuse un motif contenant une apostrophe ou un caractère de contrôle, qui casserait la commande.'],
        ),
      ],
    },
  ],
};

/* ================================================================== */
/* Comparateur diff                                                    */
/* ================================================================== */

export const DIFF_GUIDE: DocChapter = {
  id: 'guide-diff',
  title: 'Mode d\'emploi : Comparateur diff',
  intro: 'Coller deux versions d\'un texte, voir les lignes ajoutées et supprimées, copier le résultat au format diff -u.',
  tool: 'diff',
  sections: [
    {
      id: 'diff-role',
      title: 'À quoi sert l\'outil',
      summary: 'Comparer deux configurations ligne par ligne.',
      keywords: ['comparer', 'diff', 'configuration'],
      blocks: [
        p('Le comparateur affiche les différences entre deux textes, ligne par ligne, avec leurs numéros dans chaque version, et produit la sortie au format unifié (le format du ', t('diff', 'diff'), ' de git).'),
        callout('info', 'Ce qu\'il ne fait pas', 'Il ne compare ni des fichiers binaires, ni des arborescences, ni au caractère près : une ligne modifiée apparaît comme une suppression suivie d\'un ajout. Au-delà de ', NUMBER.format(MAX_LINES), ' lignes par côté, utilisez ', c('diff -u'), ' en ', t('ligne de commande', 'cli'), '.'),
      ],
    },
    {
      id: 'diff-avant',
      title: 'Avant de commencer : récupérer les deux versions',
      summary: 'Sauvegarde et version courante, ou deux serveurs.',
      keywords: ['cat', 'sauvegarde', 'get-content', 'copier'],
      blocks: [
        code('Linux : afficher un fichier pour le copier (lecture seule)', 'sudo cat /etc/ssh/sshd_config\nssh admin@192.0.2.10 \'sudo cat /etc/ssh/sshd_config\''),
        code('Windows (PowerShell)', 'Get-Content C:\\config\\app.conf | Set-Clipboard'),
        p('La seconde commande Linux lit le fichier d\'un autre ', t('serveur', 'client-serveur'), ' à travers ', t('SSH', 'ssh'), '. ', c('Set-Clipboard'), ' place directement le contenu dans le presse-papiers sous Windows.'),
      ],
    },
    {
      id: 'diff-ecran',
      title: 'L\'écran, champ par champ',
      summary: 'Deux zones de texte, un bouton d\'échange, deux options.',
      keywords: ['avant', 'après', 'inverser', 'options'],
      blocks: [
        table('Champs', ['Champ', 'Rôle'], [
          ['« Texte d\'origine (avant) »', ['La référence : configuration actuelle, sauvegarde, ', t('serveur', 'client-serveur'), ' de référence']],
          ['« Texte modifié (après) »', 'La version à examiner'],
          ['« Inverser avant / après »', 'Échange les deux textes (le sens des + et des - s\'inverse)'],
          ['« Ignorer les espaces de fin de ligne »', ['Équivalent de ', c('diff -Z')]],
          ['« Afficher toutes les lignes »', 'Sans cette option, les longues zones inchangées sont repliées'],
        ]),
        p('La comparaison se relance automatiquement peu après la dernière frappe.'),
      ],
    },
    {
      id: 'diff-resultats',
      title: 'Lire les résultats',
      summary: 'Compteurs, tableau coloré, sortie unifiée.',
      keywords: ['compteurs', 'ajoutée', 'supprimée', 'unifié'],
      blocks: [
        ul(
          [b('Compteurs'), ' : lignes ajoutées (+), supprimées (-) et inchangées.'],
          [b('« Différences ligne par ligne »'), ' : colonnes « Avant » et « Après » (numéros de ligne dans chaque version), symbole (+ ou -), puis « Ligne ». Vert : ajout ; rouge : suppression ; « … lignes inchangées masquées … » : zone repliée.'],
          [b('« Sortie unifiée »'), ' : le bloc « Format unifié (diff -u) », copiable, avec 3 lignes de contexte.'],
        ),
        p('Un message signale des fins de ligne Windows (CRLF) : elles sont ignorées pour la comparaison mais méritent d\'être corrigées sur un ', t('serveur', 'client-serveur'), ' Linux.'),
      ],
    },
    {
      id: 'diff-utiliser',
      title: 'Utiliser le résultat',
      summary: 'Relire, documenter, appliquer avec patch.',
      keywords: ['patch', 'ticket', 'revue', 'changement'],
      blocks: [
        ol(
          ['Relisez chaque ligne rouge et verte : c\'est exactement ce qui va changer.'],
          ['Copiez la sortie unifiée dans votre ticket de changement : elle documente la modification.'],
          ['Pour appliquer la différence sur un ', t('serveur', 'client-serveur'), ', enregistrez-la (', c('modif.diff'), ') puis ', c('patch --dry-run fichier < modif.diff'), ' (simulation), et sans ', c('--dry-run'), ' si tout est correct.'],
        ),
        p('Les étiquettes « avant » et « après » de la sortie remplacent les noms de fichiers ; ', c('patch'), ' les ignore quand le fichier cible est donné en argument.'),
      ],
    },
    {
      id: 'diff-fonctionnement',
      title: 'Comment ça marche',
      summary: 'Plus longue sous-séquence commune, après élagage des débuts et fins communs.',
      keywords: ['lcs', 'algorithme', 'mémoire', 'limite'],
      blocks: [
        ol(
          ['Les deux textes sont découpés en lignes ; CRLF est ramené à LF.'],
          ['Les lignes identiques au début et à la fin sont mises de côté.'],
          ['Sur le reste, un tableau calcule la plus longue sous-séquence commune (LCS) ; sa taille est bornée pour ne jamais figer l\'onglet.'],
          ['Le parcours du tableau produit les lignes inchangées, supprimées et ajoutées ; à égalité, la suppression est listée avant l\'ajout, comme ', c('diff -u'), '.'],
        ),
        p('La sortie unifiée a été vérifiée contre GNU ', t('diff'), ' et ', c('patch'), ' : appliquée au texte d\'origine, elle redonne exactement le texte modifié.'),
      ],
    },
  ],
};

/* ================================================================== */
/* SSH / sshd                                                          */
/* ================================================================== */

export const SSH_GUIDE: DocChapter = {
  id: 'guide-ssh',
  title: 'Mode d\'emploi : SSH / sshd',
  intro: 'Générer une paire de clés et l\'installer, puis produire un fichier de durcissement de sshd et la procédure pour l\'appliquer sans se couper l\'accès.',
  tool: 'ssh',
  sections: [
    {
      id: 'ssh-role',
      title: 'À quoi sert l\'outil',
      summary: 'Deux générateurs : côté poste (clé) et côté serveur (sshd).',
      keywords: ['ssh-keygen', 'sshd', 'durcissement', 'clé'],
      blocks: [
        p('Côté ', t('client', 'client-serveur'), ', la section « Clé SSH (poste client) » produit les commandes pour créer une paire de clés ', t('Ed25519', 'ed25519'), ', l\'installer sur un ', t('serveur', 'client-serveur'), ' et fixer les permissions. La section « Durcissement du serveur (sshd) » produit un fichier de configuration inspiré des recommandations de l\'ANSSI, la procédure d\'application et une analyse des risques.'),
        callout('info', 'Ce qu\'il ne fait pas', 'Il ne génère aucune clé lui-même : la ', t('clé privée', 'cle-publique'), ' doit naître sur votre poste, avec ssh-keygen, et ne jamais transiter par une page web. Il ne se connecte à aucun serveur.'),
      ],
    },
    {
      id: 'ssh-avant',
      title: 'Avant de commencer',
      summary: 'Vérifier les clés existantes et la version d\'OpenSSH.',
      keywords: ['ssh -v', 'version', 'clés existantes', 'windows'],
      blocks: [
        code('Linux, macOS, Windows (PowerShell)', 'ls ~/.ssh\nssh -V'),
        p(c('ls ~/.ssh'), ' montre les clés déjà présentes (ne pas écraser une clé utilisée ailleurs) ; ', c('ssh -V'), ' donne la version du ', t('client', 'client-serveur'), ' OpenSSH, inclus dans Windows 10 et 11.'),
        code('Sur le serveur (lecture seule)', 'sshd -V 2>&1 | head -n 1\nls /etc/ssh/sshd_config.d/'),
        p('La seconde commande liste les fichiers de configuration déjà présents : repérez un éventuel ', c('50-cloud-init.conf'), ' qui réactiverait les mots de passe.'),
      ],
    },
    {
      id: 'ssh-ecran',
      title: 'L\'écran, champ par champ',
      summary: 'Les champs des deux sections.',
      keywords: ['type de clé', 'commentaire', 'allowusers', 'maxauthtries', 'port'],
      blocks: [
        p('Deux tableaux : le poste ', t('client', 'client-serveur'), ', puis le ', t('serveur', 'client-serveur'), ' où la ', t('clé publique', 'cle-publique'), ' est installée et où sshd écoute sur un ', t('port'), ' filtré par le ', t('pare-feu'), '.'),
        table('« Clé SSH (poste client) »', ['Champ', 'Rôle'], [
          ['« Type de clé »', '« Ed25519 (recommandé) », « ECDSA P-521 » ou « RSA 4096 (compatibilité) »'],
          ['« Commentaire (-C) »', 'Repère inscrit après la clé publique, souvent compte@poste'],
          ['« Tours de dérivation (-a) »', `De ${KDF_MIN} à ${KDF_MAX} : coût de chaque essai de phrase de passe`],
          ['« Nom du fichier de clé »', 'Fichier créé dans ~/.ssh (la clé publique reçoit .pub)'],
          ['« Compte sur le serveur », « Serveur », « Port SSH »', 'Destination de la clé publique'],
        ]),
        table('« Durcissement du serveur (sshd) »', ['Champ', 'Rôle'], [
          ['« Fichier de configuration »', '00-hardening.conf (lu en premier, prioritaire) ou 99-hardening.conf (lu en dernier)'],
          ['« Port d\'écoute »', 'Port de sshd ; un changement ajoute les étapes SELinux et pare-feu'],
          ['« Comptes autorisés (AllowUsers) »', 'Liste blanche, séparée par des espaces'],
          ['« Compte avec lequel vous vous connectez »', 'Contrôle anti-verrouillage'],
          ['« Essais par connexion (MaxAuthTries) »', `De ${MAX_AUTH_TRIES_RANGE.min} à ${MAX_AUTH_TRIES_RANGE.max}`],
          ['« Désactiver les redirections (DisableForwarding) »', 'Tunnels, X11 et agent interdits'],
        ]),
      ],
    },
    {
      id: 'ssh-resultats',
      title: 'Lire les résultats',
      summary: 'Six commandes numérotées côté poste, trois blocs et une analyse côté serveur.',
      keywords: ['ssh-copy-id', 'permissions', 'analyse', 'sshd -t'],
      blocks: [
        p('Les blocs suivent l\'ordre des opérations, du poste ', t('client', 'client-serveur'), ' vers le ', t('serveur', 'client-serveur'), ' ', t('SSH', 'ssh'), ' ; la ', t('clé publique', 'cle-publique'), ' est la seule partie de la paire qui quitte votre poste.'),
        ul(
          ['Côté poste : « 1. Générer la paire de clés (poste client) », « 2. Installer la clé publique : Linux / macOS (ssh-copy-id) » ou « 2 bis. Installer la clé publique : Windows (PowerShell) », « 3. Permissions sur le poste client », « 4. Permissions sur le serveur », « 5. Tester la connexion par clé uniquement ».'],
          ['Côté serveur : « Fichier de durcissement » (contenu à enregistrer, chemin en commentaire), « Appliquer sans se couper l\'accès », « Vérifier la configuration effective ».'],
          ['« Analyse » : « Critique » si votre compte est exclu par AllowUsers ou si le fichier choisi est lu trop tard, « Attention » pour AllowUsers vide ou un changement de ', t('port'), ', « Conforme » pour les bons réglages.'],
        ),
      ],
    },
    {
      id: 'ssh-utiliser',
      title: 'Appliquer, vérifier, annuler',
      summary: 'La procédure sûre, et comment revenir en arrière.',
      keywords: ['reload', 'sshd -t', 'annuler', 'session de secours'],
      blocks: [
        ol(
          ['Générez et installez la clé, puis vérifiez la commande 5 : la connexion doit réussir SANS mot de passe.'],
          ['Sur le ', t('serveur', 'client-serveur'), ', gardez une session ouverte. Enregistrez le fichier avec ', c('sudoedit'), ' au chemin indiqué.'],
          ['Exécutez le bloc « Appliquer sans se couper l\'accès » : ', c('sshd -t'), ' teste la syntaxe AVANT le rechargement.'],
          ['Depuis un second ', t('terminal', 'cli'), ', ouvrez une nouvelle connexion, puis lancez « Vérifier la configuration effective ».'],
        ),
        p('Pour annuler : supprimez le fichier (', c('sudo rm /etc/ssh/sshd_config.d/00-hardening.conf'), '), puis ', c('sudo sshd -t && sudo systemctl reload ssh'), ' depuis la session de secours.'),
      ],
    },
    {
      id: 'ssh-fonctionnement',
      title: 'Comment ça marche',
      summary: 'Validation par liste blanche et une seule valeur par mot-clé.',
      keywords: ['validation', 'liste blanche', 'mot-clé', 'première valeur'],
      blocks: [
        ul(
          ['Comptes, nom de ', t('serveur', 'client-serveur'), ', ', t('port'), ', commentaire et nom de fichier sont validés par des listes blanches strictes : rien de ce que vous tapez ne peut injecter une commande dans le ', t('shell', 'cli'), '. Une valeur hors règle est refusée, jamais corrigée.'],
          ['Le fichier généré n\'écrit qu\'une valeur par mot-clé, puisque sshd garde la première lue.'],
          ['Le contrôle anti-verrouillage compare le compte de connexion à la liste AllowUsers.'],
          ['Ces commandes n\'ont pas été exécutées par l\'application : validez toujours avec ', c('sshd -t'), ' sur votre serveur.'],
        ),
      ],
    },
  ],
};

/* ================================================================== */
/* Secrets / Entropie                                                  */
/* ================================================================== */

export const SECRETS_GUIDE: DocChapter = {
  id: 'guide-secrets',
  title: 'Mode d\'emploi : Secrets / Entropie',
  intro: 'Générer un mot de passe, une phrase de passe, une clé ou un UUID, évaluer un mot de passe et décoder un UUID.',
  tool: 'secrets',
  sections: [
    {
      id: 'secrets-role',
      title: 'À quoi sert l\'outil',
      summary: 'Produire des secrets vraiment aléatoires et mesurer leur solidité.',
      keywords: ['générateur', 'mot de passe', 'clé', 'uuid', 'entropie'],
      blocks: [
        p('Trois sections : « Générateur » (quatre types de secrets dont l\'', t('UUID', 'uuid'), ', avec leur ', t('entropie'), ' expliquée), « Analyser un mot de passe » (estimation et motifs faibles) et « Inspecter un UUID » (version, variante, date de création).'),
        callout('info', 'Ce qu\'il ne fait pas', 'Il ne conserve rien : aucun secret n\'est stocké, placé dans l\'URL ni envoyé. Il ne remplace pas un coffre-fort de mots de passe, où le secret doit être rangé aussitôt.'),
      ],
    },
    {
      id: 'secrets-avant',
      title: 'Avant de commencer : connaître la contrainte',
      summary: 'Longueur maximale, caractères refusés, usage humain ou machine.',
      keywords: ['politique', 'caractères', 'longueur', 'contrainte'],
      blocks: [
        ul(
          ['Un secret tapé par un humain : phrase de passe. Un secret collé dans une configuration : clé technique ou mot de passe long.'],
          ['Vérifiez la politique du système cible : longueur maximale, caractères interdits (certains équipements refusent les symboles).'],
          ['Pour un secret à dicter ou recopier : cochez « Exclure les caractères ambigus ».'],
        ),
      ],
    },
    {
      id: 'secrets-ecran',
      title: 'L\'écran, champ par champ',
      summary: 'Les options de chaque type de secret.',
      keywords: ['longueur', 'symboles', 'mots', 'séparateur', 'encodage'],
      blocks: [
        p('Les tailles s\'expriment en ', t('bits', 'bit'), ' ; une clé s\'affiche en ', t('hexadécimal', 'hexadecimal'), ', ', t('Base64', 'base64'), ' ou ', t('Base64URL', 'base64url'), ' ; un ', t('UUID', 'uuid'), ' est un identifiant, pas un secret.'),
        table('« Générateur »', ['Type de secret', 'Options'], [
          ['« Mot de passe »', `« Longueur » (${PASSWORD_LENGTH.min} à ${PASSWORD_LENGTH.max}), « Minuscules (a-z) », « Majuscules (A-Z) », « Chiffres (0-9) », « Symboles », « Exclure les caractères ambigus »`],
          ['« Phrase de passe »', `« Nombre de mots » (${PASSPHRASE_WORDS.min} à ${PASSPHRASE_WORDS.max}, parmi ${WORDLIST.length}), « Séparateur », « Majuscule initiale », « Ajouter un chiffre »`],
          ['« Clé technique (aléa brut) »', '« Taille » (128, 256 ou 512 bits), « Encodage » (Hexadécimal, Base64, Base64URL)'],
          ['« UUID v4 »', 'Aucune'],
        ]),
        p('Chaque changement d\'option produit un nouveau secret ; le bouton « Générer » en tire un autre avec les mêmes options. Les symboles utilisés sont ', c(SYMBOLS), ' : ni apostrophe, ni guillemet, ni barre oblique inverse, ni espace, pour coller le secret sans échappement.'),
        p('Dans « Analyser un mot de passe », le champ « Mot de passe à évaluer » est masqué ; la case « Afficher » le rend lisible.'),
      ],
    },
    {
      id: 'secrets-resultats',
      title: 'Lire les résultats',
      summary: 'Le secret, son badge de force et le calcul détaillé.',
      keywords: ['badge', 'bits', 'verdict', 'force'],
      blocks: [
        ul(
          [b('Secret généré'), ' : affiché dans un cadre, avec le bouton « Copier ».'],
          [b('Badge'), ' : niveau (« Très faible », « Faible », « Moyen », « Fort ») et ', t('entropie'), ' en ', t('bits', 'bit'), '.'],
          [b('Calcul'), ' : la formule, par exemple « 6 mots tirés parmi ', String(WORDLIST.length), ' ».'],
        ),
        p('L\'analyse d\'un mot de passe saisi affiche « Longueur », « Types de caractères », « Taille de l\'alphabet », « Entropie maximale » et « Verdict », puis des constats : mot de passe courant, suite prévisible, répétition, année. L\'entropie affichée est un MAXIMUM : elle suppose un tirage au hasard.'),
      ],
    },
    {
      id: 'secrets-utiliser',
      title: 'Utiliser le résultat',
      summary: 'Copier, ranger dans le coffre-fort, vider le presse-papiers.',
      keywords: ['copier', 'coffre-fort', 'presse-papiers', 'cliphist'],
      blocks: [
        ol(
          ['Copiez le secret et collez-le directement dans votre coffre-fort de mots de passe, puis dans le système cible.'],
          ['Videz l\'historique du presse-papiers (', c('cliphist wipe'), ' sous Hyprland, Win+V puis « Effacer tout » sous Windows).'],
          ['Rechargez la page : le secret disparaît définitivement.'],
        ),
        callout('danger', 'Ne pas évaluer un secret réel', 'N\'utilisez pas « Analyser un mot de passe » avec un mot de passe en service ou un secret de votre entreprise : évaluez un mot de passe du même modèle.'),
      ],
    },
    {
      id: 'secrets-fonctionnement',
      title: 'Comment ça marche',
      summary: 'crypto.getRandomValues, rejet du biais modulo, calcul exact de l\'entropie.',
      keywords: ['crypto', 'aléa', 'biais', 'inclusion-exclusion'],
      blocks: [
        ul(
          ['Tout l\'aléa vient de ', c('crypto.getRandomValues'), ', le générateur cryptographique du navigateur.'],
          ['Chaque caractère ou mot est tiré par échantillonnage avec rejet : aucun biais modulo.'],
          ['Si un type de caractère coché manque, tout le mot de passe est retiré. L\'', t('entropie'), ' affichée compte exactement les mots de passe qui contiennent chaque type, d\'où une valeur un peu inférieure au maximum théorique.'],
          ['Un ', t('UUID', 'uuid'), ' v4 fixe 6 bits (version et variante) : il reste 122 bits aléatoires.'],
        ),
        p('Pour approfondir : chapitre « Secrets, aléa et entropie » des Fondamentaux, ou l\'outil ', go('encoding', 'Encodage / Hachage'), ' pour convertir une clé d\'un encodage à l\'autre.'),
      ],
    },
  ],
};
