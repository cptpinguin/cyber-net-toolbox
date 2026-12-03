/**
 * Rubrique « Exemples » pour les outils d'administration système : droits
 * chmod, LVM, expressions régulières, comparaison de textes, SSH et secrets.
 * Trois scénarios par outil, structurés Contexte -> Étapes -> Interprétation -> Pièges.
 *
 * Données d'exemple : adresses de documentation (RFC 5737), domaines réservés
 * (RFC 2606) et comptes fictifs. Ne jamais remplacer par des données réelles.
 */
import { STRENGTH_THRESHOLDS } from '../tools/secrets/secrets';
import { WORDLIST } from '../tools/secrets/wordlist';
import { c, callout, go, p, t, table, ul } from './build';
import type { Scenario } from './model';

const WORD_BITS = Math.log2(WORDLIST.length);
const frNumber = (value: number, digits: number): string => value.toLocaleString('fr-FR', { maximumFractionDigits: digits });
const bits = (words: number): string => frNumber(words * WORD_BITS, 1);

/* ================================================================== */
/* Droits chmod                                                        */
/* ================================================================== */

const CHMOD: readonly Scenario[] = [
  {
    id: 'chmod-cle-privee',
    tool: 'chmod',
    title: 'SSH refuse la clé : « UNPROTECTED PRIVATE KEY FILE »',
    level: 'débutant',
    keywords: ['ssh', 'clé privée', '600', '700', 'permissions too open'],
    context: [
      p('En vous connectant avec ', c('ssh -i /home/alice/.ssh/id_ed25519 alice@srv01.example.com'), ', le ', t('client SSH', 'ssh'), ' affiche ', c('Permissions 0644 for \'/home/alice/.ssh/id_ed25519\' are too open'), ' et ignore la clé. La ', t('clé privée', 'cle-publique'), ' a été copiée depuis une sauvegarde, qui a perdu ses droits d\'origine.'),
    ],
    steps: [
      ['Ouvrez le ', go('chmod', 'calculateur de droits'), ' et saisissez ', c('600'), ' dans « Notation octale » : la grille coche lecture et écriture pour le propriétaire seulement.'],
      ['Dans « Chemin cible », indiquez ', c('/home/alice/.ssh/id_ed25519'), ' (le chemin complet : l\'outil refuse ', c('~'), ', interprété par le ', t('shell', 'cli'), ').'],
      ['Lisez l\'« Analyse de sécurité » : « Accès réservé au propriétaire ». Copiez le bloc « Commande chmod (octale) » et exécutez-le sans ', t('sudo'), ' : la clé vous appartient.'],
      ['Recommencez avec ', c('700'), ' sur le répertoire ', c('/home/alice/.ssh'), ', puis contrôlez avec le bloc « Vérification (stat) ».'],
    ],
    interpretation: [
      p('Le ', t('client', 'client-serveur'), ' OpenSSH refuse toute clé privée lisible par un autre compte : quelqu\'un qui peut la lire peut se faire passer pour vous. Les droits attendus sont les suivants.'),
      table('Droits attendus dans ~/.ssh', ['Élément', 'Mode', 'Pourquoi'], [
        [[c('~/.ssh')], '700', 'Seul le propriétaire liste et traverse le répertoire'],
        [[c('id_ed25519')], '600', 'Secret : lecture et écriture pour le propriétaire seulement'],
        [[c('id_ed25519.pub')], '644', 'Public par nature, lisible par tous sans risque'],
        [[c('authorized_keys')], '600', 'Liste des clés acceptées : personne d\'autre ne doit pouvoir y ajouter la sienne'],
      ]),
    ],
    pitfalls: [
      ['Ne lancez pas ', c('chmod -R 600 ~/.ssh'), ' : le répertoire perd son droit d\'exécution (x), qui permet de le traverser, et plus rien n\'y est accessible.'],
      ['Sous Windows, OpenSSH lit les droits NTFS (une ', t('ACL', 'acl'), ') et non le mode Unix : retirez l\'héritage avec ', c('icacls.exe $env:USERPROFILE\\.ssh\\id_ed25519 /inheritance:r /grant:r "${env:USERNAME}:R"'), ' dans PowerShell.'],
      ['Si la sauvegarde a exposé la clé (partage réseau, clé USB), changer ses droits ne suffit pas : générez une nouvelle paire et retirez l\'ancienne clé publique des ', t('serveurs', 'client-serveur'), '.'],
    ],
  },
  {
    id: 'chmod-dossier-equipe',
    tool: 'chmod',
    title: 'Préparer un répertoire partagé par une équipe',
    level: 'intermédiaire',
    keywords: ['sgid', 'sticky', 'groupe', 'partage', '3770', 'chgrp'],
    context: [
      p('Les membres du groupe ', c('dev'), ' doivent tous écrire dans ', c('/srv/projet'), ' sur un ', t('serveur', 'client-serveur'), ' Linux. Aujourd\'hui, chaque fichier créé appartient au groupe personnel de son auteur, et les collègues ne peuvent pas le modifier. Il arrive aussi qu\'un membre supprime par erreur le fichier d\'un autre.'),
    ],
    steps: [
      ['Dans le ', go('chmod', 'calculateur de droits'), ', cochez lecture, écriture et exécution pour « Propriétaire (u) » et « Groupe (g) », rien pour « Autres (o) » : ', c('770'), '.'],
      ['Parmi les ', t('bits', 'bit'), ' spéciaux (section « Bits spéciaux »), cochez « SGID (2000) » (le ', t('SGID', 'sgid'), ') puis « Sticky bit (1000) » (le ', t('sticky bit', 'sticky-bit'), ') : la notation octale devient ', c('3770'), ' et la symbolique ', c('rwxrws--T'), '.'],
      ['Lisez l\'analyse : « SGID actif » (avertissement, légitime sur un répertoire de projet) et « Répertoire d\'équipe protégé par le sticky bit ».'],
      ['Avant la commande ', t('chmod'), ' copiée, attribuez le groupe : ', c('sudo chgrp dev /srv/projet'), '.'],
    ],
    interpretation: [
      p('Le SGID posé sur un répertoire fait hériter du groupe ', c('dev'), ' à tout nouveau fichier : le groupe ne dépend plus de la personne qui crée. Le sticky bit limite la suppression et le renommage au propriétaire de chaque fichier (et à ', t('root', 'sudo'), ').'),
      callout('info', 'Le maillon manquant : le masque de création', 'Le SGID fixe le groupe, pas les droits. Avec un ', t('umask'), ' de 022, les fichiers naissent en 644 et le groupe ne peut pas les modifier. Saisissez 007 dans le « Calculateur umask » : fichiers en 660, répertoires en 770.'),
    ],
    pitfalls: [
      ['Le SGID ne s\'applique qu\'aux fichiers créés après coup : pour l\'existant, lancez ', c('sudo chgrp -R dev /srv/projet'), ' puis ajustez les droits.'],
      ['Un nouveau membre du groupe doit ouvrir une nouvelle session pour que l\'appartenance soit prise en compte (vérifiez avec ', c('id'), ').'],
      ['Pour des besoins plus fins (un deuxième groupe en lecture seule), les ', t('ACL', 'acl'), ' POSIX (', c('setfacl'), ') prennent le relais : l\'outil ne les gère pas.'],
    ],
  },
  {
    id: 'chmod-reparer-777',
    tool: 'chmod',
    title: 'Réparer un site web passé en 777',
    level: 'intermédiaire',
    keywords: ['777', 'www-data', 'nginx', 'find', 'umask', 'permission denied'],
    context: [
      p('Pour corriger un « Permission denied », un collègue a exécuté ', c('sudo chmod -R 777 /var/www/site'), '. Le site fonctionne, mais l\'audit de sécurité le signale. Le contenu appartient à ', c('deploy'), ', le service web tourne sous ', c('www-data'), ' et n\'a besoin d\'écrire que dans ', c('uploads/'), '.'),
    ],
    steps: [
      ['Saisissez ', c('777'), ' dans le ', go('chmod', 'calculateur de droits'), ' : l\'analyse affiche « 777 : lecture, écriture et exécution pour tout le monde » en danger.'],
      ['Saisissez ', c('750'), ' (répertoires) puis ', c('640'), ' (fichiers) : plus aucun droit pour les autres. Le groupe ', c('www-data'), ' lit sans pouvoir modifier.'],
      ['Appliquez par type avec ', c('find'), ', qui sépare répertoires et fichiers (voir l\'interprétation), puis rendez ', c('uploads/'), ' inscriptible par le groupe : ', c('sudo chmod 770 /var/www/site/uploads'), '.'],
      ['Pour le ', t('umask'), ', saisissez ', c('027'), ' dans le « Calculateur umask » : c\'est la valeur à donner au compte ', c('deploy'), ' pour que les prochains fichiers naissent déjà corrects.'],
    ],
    interpretation: [
      p('En 777, n\'importe quel compte ou service compromis du ', t('serveur', 'client-serveur'), ' peut remplacer un script du site et y déposer une porte dérobée. Correction type, après ', c('sudo chown -R deploy:www-data /var/www/site'), ' :'),
      ul(
        [c('sudo find /var/www/site -type d -exec chmod 750 {} +'), ' : les répertoires gardent x, nécessaire pour les traverser.'],
        [c('sudo find /var/www/site -type f -exec chmod 640 {} +'), ' : les fichiers perdent x, inutile pour du contenu servi.'],
      ),
    ],
    pitfalls: [
      ['Un ', c('chmod -R 640'), ' global retire x aux répertoires : le serveur web répond alors 403 partout.'],
      ['Ne donnez pas la propriété du code à ', c('www-data'), ' : un service qui peut réécrire son propre code transforme toute faille en prise de contrôle.'],
      ['Profitez de l\'audit pour recenser les programmes ', t('SUID', 'suid'), ' : ', c('sudo find / -xdev -perm -4000 -type f'), '.'],
    ],
  },
];

/* ================================================================== */
/* LVM                                                                 */
/* ================================================================== */

const LVM: readonly Scenario[] = [
  {
    id: 'lvm-nouveau-disque',
    tool: 'lvm',
    title: 'Mettre en service un nouveau disque avec LVM',
    level: 'débutant',
    keywords: ['pvcreate', 'vgcreate', 'lvcreate', 'mkfs', 'fstab', 'uuid'],
    context: [
      p('Un disque vide de 50 Gio vient d\'être ajouté à une machine virtuelle. Vous voulez y héberger ', c('/srv/data'), ' sur 20 Gio, en ', t('ext4'), ', en gardant le reste en réserve. ', t('LVM', 'lvm'), ' permettra d\'agrandir le volume plus tard sans repartitionner.'),
    ],
    steps: [
      ['Commencez en lecture seule : ', c('lsblk -f'), ' doit montrer le nouveau disque (ici ', c('/dev/sdb'), ') sans système de fichiers ni point de montage.'],
      ['Dans l\'', go('lvm', 'assistant LVM'), ', choisissez « Créer un volume », puis renseignez ', c('/dev/sdb'), ', ', c('vg_data'), ', ', c('lv_srv'), ', ', c('20G'), ', ext4 et ', c('/srv/data'), '.'],
      ['Lisez le cadre « À lire avant d\'exécuter » : ', c('pvcreate'), ' efface l\'accès aux données présentes sur le disque désigné.'],
      ['Exécutez les étapes une par une (bouton « Copier toutes les étapes » pour les archiver), puis le bloc « Contrôles avant et après (lecture seule) ».'],
    ],
    interpretation: [
      p('Les étapes ont construit trois couches, le ', t('PV', 'pv'), ', le ', t('VG', 'vg'), ' et le ', t('LV', 'lv'), ', puis le système de fichiers :'),
      table('Ce que chaque étape a construit', ['Couche', 'Commande', 'Résultat'], [
        ['Volume physique', [c('pvcreate /dev/sdb')], 'Le disque est utilisable par LVM'],
        ['Groupe de volumes', [c('vgcreate vg_data /dev/sdb')], '50 Gio mis en commun'],
        ['Volume logique', [c('lvcreate -n lv_srv -L 20G vg_data')], [c('/dev/vg_data/lv_srv'), ', 30 Gio restent libres']],
        ['Système de fichiers', [c('mkfs.ext4')], 'Le volume peut stocker des fichiers'],
      ]),
      p('La ligne ajoutée à ', c('/etc/fstab'), ' désigne le volume par son ', t('UUID', 'uuid'), ' : il reste monté même si le disque change de nom au prochain démarrage.'),
    ],
    pitfalls: [
      ['Si l\'outil signale que ', c('/dev/sda'), ' est souvent le disque système, arrêtez-vous : vérifiez avec ', c('lsblk -f'), ' avant toute écriture.'],
      ['Ne redémarrez pas avant que ', c('sudo findmnt --verify'), ' soit propre : une ligne fstab fausse peut bloquer le démarrage. La copie ', c('/etc/fstab.bak'), ' sert à revenir en arrière.'],
      ['Gardez de l\'espace libre dans le groupe : 100%FREE ne laisse rien pour un instantané ou pour agrandir un autre volume.'],
    ],
  },
  {
    id: 'lvm-etendre',
    tool: 'lvm',
    title: 'Agrandir un volume plein sans arrêter le service',
    level: 'intermédiaire',
    keywords: ['lvextend', 'lvresize', 'df', 'vgs', 'vfree', 'vgextend'],
    context: [
      p(c('df -h /srv/data'), ' affiche 95 % d\'occupation et l\'application commence à échouer. Le volume ', c('/dev/vg_data/lv_srv'), ' est en ', t('XFS', 'xfs'), ' et doit grandir de 5 Gio, si possible sans coupure.'),
    ],
    steps: [
      ['Mesurez l\'espace disponible : ', c('sudo vgs vg_data'), ', colonne VFree (espace libre du ', t('groupe de volumes', 'vg'), ').'],
      ['Dans l\'', go('lvm', 'assistant LVM'), ', choisissez « Étendre un volume » et saisissez ', c('5G'), ' dans « Taille » : c\'est la quantité ajoutée.'],
      ['Si VFree est inférieur à 5 Gio, cochez « Ajouter un nouveau disque » et indiquez le disque supplémentaire (', c('/dev/sdc'), ') : l\'outil ajoute les étapes ', c('pvcreate'), ' et ', c('vgextend'), '.'],
      ['Exécutez ', c('lvresize -r'), ' puis vérifiez avec ', c('df -hT /srv/data'), '.'],
    ],
    interpretation: [
      p('L\'option ', c('-r'), ' agrandit le ', t('volume logique', 'lv'), ' puis, dans la foulée, le système de fichiers (', c('xfs_growfs'), ' pour XFS, ', c('resize2fs'), ' pour ', t('ext4'), '). Les deux savent grandir pendant que le volume est monté : le service continue de tourner.'),
    ],
    pitfalls: [
      ['Sans ', c('-r'), ', le volume grandit mais ', c('df'), ' n\'affiche aucun gain : rattrapez avec ', c('xfs_growfs /srv/data'), ' ou ', c('resize2fs'), '.'],
      ['Sur une machine virtuelle, si vous avez agrandi le disque existant au lieu d\'en ajouter un, il faut d\'abord étendre le ', t('volume physique', 'pv'), ' (', c('pvresize'), ') : l\'outil ne couvre pas ce cas.'],
      ['Agrandir ne remplace pas l\'enquête : cherchez ce qui remplit le disque (', c('sudo du -xh /srv/data --max-depth=1'), ', journaux non tournés).'],
    ],
  },
  {
    id: 'lvm-reduire',
    tool: 'lvm',
    title: 'Réduire un volume pour libérer de l\'espace',
    level: 'avancé',
    keywords: ['lvreduce', 'resize2fs', 'xfsdump', 'démonter', 'sauvegarde'],
    context: [
      p('Le volume ', c('lv_srv'), ' (20 Gio, ', t('ext4'), ') n\'utilise que 6 Gio. Vous voulez le ramener à 15 Gio pour rendre 5 Gio au ', t('groupe de volumes', 'vg'), '. Une interruption de service courte est acceptée.'),
      callout('danger', 'Opération à risque', 'Une réduction mal ordonnée détruit des données. Sauvegarde vérifiée obligatoire avant de commencer.'),
    ],
    steps: [
      ['Dans l\'', go('lvm', 'assistant LVM'), ', choisissez « Réduire un volume » et saisissez ', c('15G'), ' : la taille FINALE, pas la quantité retirée.'],
      ['Lisez le cadre « À lire avant d\'exécuter », puis contrôlez l\'occupation avec ', c('df -hT /srv/data'), ' : elle doit être nettement inférieure à 15 Gio.'],
      ['Arrêtez les services qui utilisent le volume, puis ', c('sudo umount /srv/data'), '.'],
      ['Lancez ', c('sudo lvreduce -r -L 15G /dev/vg_data/lv_srv'), ', remontez et vérifiez avec ', c('df -hT'), ' et ', c('sudo lvs vg_data'), '.'],
    ],
    interpretation: [
      p('L\'ordre est imposé : le système de fichiers doit rétrécir AVANT le ', t('volume logique', 'lv'), ', sinon la fin des données est coupée. ', c('lvreduce -r'), ' appelle ', c('resize2fs'), ' puis réduit le volume, dans le bon ordre et en une seule commande ; ext4 exige pour cela d\'être démonté.'),
      p('Si le volume est en ', t('XFS', 'xfs'), ', l\'outil change de procédure : XFS ne se réduit jamais. Il propose sauvegarde (', c('xfsdump'), '), recréation plus petite, reformatage puis restauration (', c('xfsrestore'), ').'),
    ],
    pitfalls: [
      ['Ne lancez jamais ', c('lvreduce'), ' sans ', c('-r'), ' sur un volume qui contient des données : le système de fichiers garderait son ancienne taille et serait tronqué.'],
      ['Une sauvegarde non testée n\'en est pas une : restaurez au moins un fichier pour vérifier.'],
      ['Si ', c('umount'), ' répond « target is busy », identifiez le processus avec ', c('sudo fuser -vm /srv/data'), ' au lieu de forcer.'],
    ],
  },
];

/* ================================================================== */
/* Expressions régulières                                              */
/* ================================================================== */

const REGEX: readonly Scenario[] = [
  {
    id: 'regex-ssh-attaques',
    tool: 'regex',
    title: 'Repérer les adresses qui attaquent SSH dans auth.log',
    level: 'débutant',
    keywords: ['auth.log', 'failed password', 'brute force', 'grep', 'uniq', 'journalctl'],
    context: [
      p('Un ', t('serveur', 'client-serveur'), ' exposé sur Internet ralentit. Vous soupçonnez une attaque par ', t('force brute', 'brute-force'), ' sur ', t('SSH', 'ssh'), ' et voulez savoir quelles ', t('adresses IP', 'ipv4'), ' insistent, sur quels comptes et depuis quel ', t('port'), ' source.'),
    ],
    steps: [
      ['Dans l\'', go('regex', 'atelier regex'), ', cliquez sur « Échecs de connexion SSH (utilisateur, IP, port) » dans la « Bibliothèque de motifs » : le motif et un journal d\'exemple se chargent.'],
      ['Collez quelques centaines de lignes de votre journal dans « Texte à analyser » (après avoir retiré ce qui identifie votre entreprise si vous comptez partager une capture).'],
      ['Lisez « Valeurs les plus fréquentes » : le groupe 2 donne les adresses, le groupe 1 les comptes tentés.'],
      ['Pour le journal complet, renseignez « Fichier journal » (', c('/var/log/auth.log'), ') et copiez le bloc « Compter les valeurs (grep, sort, uniq) ».'],
    ],
    interpretation: [
      p('Une adresse comme ', c('203.0.113.45'), ' avec des centaines d\'échecs sur des comptes variés (', c('admin'), ', ', c('oracle'), ', ', c('test'), ') trahit un robot. Des échecs isolés sur votre propre compte relèvent plutôt d\'une faute de frappe.'),
      p('Réponse durable : ', t('authentification', 'authentification'), ' par clé uniquement (voir l\'', go('ssh', 'outil SSH'), '), puis blocage temporaire automatique (fail2ban, outil tiers à auditer avant installation) ou règle de ', t('pare-feu'), '.'),
    ],
    pitfalls: [
      ['Sur Debian 12 et les systèmes sans rsyslog, ', c('/var/log/auth.log'), ' n\'existe pas : lisez le journal avec ', c('journalctl -u ssh --since today'), ' (unité ', c('sshd'), ' sous RHEL) et passez la sortie à grep.'],
      ['Les lignes « Invalid user » ont leur propre motif dans la bibliothèque : comptez-les aussi.'],
      ['Ne bloquez pas une adresse sans vérifier qu\'elle n\'est pas la vôtre ou celle de la supervision.'],
    ],
  },
  {
    id: 'regex-nginx-5xx',
    tool: 'regex',
    title: 'Isoler les erreurs serveur dans un journal Nginx',
    level: 'intermédiaire',
    keywords: ['nginx', 'access.log', '500', '502', 'code http', 'groupe nommé'],
    context: [
      p('Des utilisateurs signalent des pages blanches intermittentes sur ', c('www.example.com'), '. Le journal d\'accès de ', t('Nginx', 'nginx'), ' contient des milliers de lignes ; vous cherchez les réponses ', t('HTTP', 'http'), ' en erreur et leur origine.'),
    ],
    steps: [
      ['Dans la « Bibliothèque de motifs » de l\'', go('regex', 'atelier regex'), ', choisissez « Erreurs HTTP 4xx et 5xx ». Le drapeau « m (multiligne) » est coché : ', c('^'), ' désigne alors le début de chaque ligne.'],
      ['Remplacez ', c('[45]'), ' par ', c('5'), ' dans le motif pour ne garder que les erreurs côté ', t('serveur', 'client-serveur'), '.'],
      ['Lisez « Groupes capturés » : groupe 1 l\'adresse du ', t('client', 'client-serveur'), ', groupe 2 le ', t('code d\'état', 'code-etat'), '.'],
      ['Copiez « Filtrer le journal (grep) » avec ', c('/var/log/nginx/access.log'), ' comme fichier pour traiter le journal entier.'],
    ],
    interpretation: [
      table('Lire les codes 5xx', ['Code', 'Sens côté Nginx', 'Piste'], [
        ['500', 'L\'application a échoué', 'Journal de l\'application'],
        ['502', 'L\'application ne répond pas ou a coupé la connexion', [c('systemctl status'), ' du service, journal d\'erreurs Nginx']],
        ['504', 'L\'application a répondu trop tard', 'Requêtes lentes, délai proxy_read_timeout'],
      ]),
      p('Si les 502 se concentrent sur quelques minutes, croisez avec ', c('/var/log/nginx/error.log'), ' à la même heure.'),
    ],
    pitfalls: [
      ['Sans le drapeau m, ', c('^'), ' ne correspond qu\'au tout début du texte collé : une seule ligne est trouvée. grep, lui, travaille ligne par ligne et n\'en a pas besoin.'],
      ['Un format de journal personnalisé (directive ', c('log_format'), ') décale les champs : adaptez le motif sur quelques lignes réelles.'],
      ['Les adresses des clients sont des données personnelles : ne collez pas un journal de production dans un service en ligne (l\'outil, lui, ne transmet rien).'],
    ],
  },
  {
    id: 'regex-redos',
    tool: 'regex',
    title: 'Une expression de validation qui fige le serveur',
    level: 'avancé',
    keywords: ['redos', 'backtracking', 'validation', 'owasp', 'quantificateurs imbriqués'],
    context: [
      p('Une application valide le champ « nom complet » avec ', c('^(\\w+\\s?)*$'), '. En test de charge, une seule requête contenant ', c('aaaaaaaaaaaaaaaaaaaaaaaaaaaa!'), ' occupe un cœur processeur pendant plusieurs secondes.'),
    ],
    steps: [
      ['Collez cette ', t('regex', 'regex'), ' dans « Expression régulière » de l\'', go('regex', 'atelier regex'), '. L\'outil le bloque et affiche l\'avertissement « Quantificateurs imbriqués ».'],
      ['N\'activez pas « Exécuter malgré le risque » : sur un long texte, l\'onglet du navigateur se figerait comme le ', t('serveur', 'client-serveur'), '.'],
      ['Saisissez la forme corrigée ', c('^[\\w ]*$'), ' : plus aucun avertissement, et les mêmes noms sont acceptés.'],
    ],
    interpretation: [
      p('Le groupe ', c('(\\w+\\s?)*'), ' peut découper « aaaa » de nombreuses façons (a|aaa, aa|aa, a|a|aa…). Quand la ligne échoue à cause du ', c('!'), ' final, le moteur essaie TOUS les découpages : leur nombre double à chaque caractère. C\'est un ', t('ReDoS', 'redos'), ', classé par l\'OWASP parmi les dénis de service applicatifs.'),
      p('Une classe de caractères répétée une seule fois (', c('[\\w ]*'), ') n\'offre qu\'un découpage possible : le temps devient proportionnel à la longueur du texte.'),
    ],
    pitfalls: [
      ['L\'analyse est une heuristique prudente : elle signale aussi ', c('^\\w+(?: \\w+)*$'), ', pourtant sûr car chaque répétition commence par une espace. Une alerte se vérifie, elle ne se contourne pas à l\'aveugle.'],
      ['Limitez aussi la longueur de la saisie avant d\'appliquer l\'expression : c\'est la protection la plus simple.'],
      ['Côté serveur, un moteur à temps linéaire (RE2, ou le moteur de grep) élimine cette classe de problème.'],
    ],
  },
];

/* ================================================================== */
/* Comparaison de textes                                               */
/* ================================================================== */

const DIFF: readonly Scenario[] = [
  {
    id: 'diff-config-sauvegarde',
    tool: 'diff',
    title: 'Vérifier ce qui a changé depuis la sauvegarde d\'une configuration',
    level: 'débutant',
    keywords: ['sshd_config', 'sauvegarde', 'audit', 'changement', 'configuration'],
    context: [
      p('Avant toute modification, vous copiez la configuration (', c('sudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak'), '). Quelques jours plus tard, le service se comporte différemment : vous voulez savoir exactement ce qui a été modifié depuis.'),
    ],
    steps: [
      ['Affichez les deux fichiers dans un ', t('terminal', 'cli'), ' (', c('sudo cat /etc/ssh/sshd_config.bak'), ' puis le fichier actuel).'],
      ['Collez la sauvegarde dans « Texte d\'origine (avant) » et la version actuelle dans « Texte modifié (après) » du ', go('diff', 'comparateur'), '.'],
      ['Lisez les compteurs puis la section « Différences ligne par ligne » : les zones identiques sont repliées, seules les modifications et 3 lignes de contexte restent visibles.'],
    ],
    interpretation: [
      p('Une ligne modifiée apparaît comme une suppression (rouge, symbole moins) suivie d\'un ajout (vert, symbole plus). Par exemple ', c('-PasswordAuthentication no'), ' puis ', c('+PasswordAuthentication yes'), ' : quelqu\'un a réactivé les mots de passe.'),
      p('Sur le ', t('serveur', 'client-serveur'), ', la même vérification s\'obtient sans copier-coller avec ', c('sudo diff -u /etc/ssh/sshd_config.bak /etc/ssh/sshd_config'), '.'),
    ],
    pitfalls: [
      ['Ne collez jamais un fichier contenant des secrets (', c('.env'), ', chaînes de connexion) dans un comparateur en ligne. Ici, tout reste dans le navigateur, mais la règle vaut aussi pour vos captures d\'écran.'],
      ['Pour ', t('SSH', 'ssh'), ', lisez aussi ', c('/etc/ssh/sshd_config.d/'), ' : un fichier inclus peut changer le comportement sans toucher au fichier principal.'],
      ['Une sauvegarde ', c('.bak'), ' laissée dans le même répertoire peut être lue par un ', c('Include *'), ' trop large : rangez-la ailleurs si le logiciel charge tout le dossier.'],
    ],
  },
  {
    id: 'diff-patch-serveurs',
    tool: 'diff',
    title: 'Reporter une modification sur un deuxième serveur',
    level: 'intermédiaire',
    keywords: ['patch', 'diff -u', 'nginx.conf', 'dry-run', 'format unifié'],
    context: [
      p('Vous avez ajusté ', c('/etc/nginx/nginx.conf'), ' sur ', c('web1.example.com'), ' et devez appliquer exactement la même modification sur ', c('web2.example.com'), ', dont le fichier contient d\'autres réglages locaux qu\'il ne faut pas écraser. Un ', t('diff'), ' transporte la modification seule.'),
    ],
    steps: [
      ['Dans le ', go('diff', 'comparateur'), ', collez l\'ancienne version (avant) et la nouvelle (après) du fichier de web1.'],
      ['Copiez le bloc « Format unifié (diff -u) » de la section « Sortie unifiée » et enregistrez-le sur web2 sous ', c('/tmp/nginx.patch'), '.'],
      ['Sur web2, sauvegardez puis testez sans rien écrire : ', c('sudo cp /etc/nginx/nginx.conf /etc/nginx/nginx.conf.bak'), ' et ', c('sudo patch --dry-run /etc/nginx/nginx.conf < /tmp/nginx.patch'), '.'],
      ['Si le test passe, relancez sans ', c('--dry-run'), ', validez avec ', c('sudo nginx -t'), ' puis ', c('sudo systemctl reload nginx'), '.'],
    ],
    interpretation: [
      p('Le format unifié ne transporte que les lignes modifiées et leur contexte : ', c('patch'), ' retrouve l\'endroit même si le reste du fichier diffère. S\'il ne retrouve pas le contexte, il refuse le morceau concerné (« FAILED ») au lieu d\'écrire au hasard.'),
    ],
    pitfalls: [
      ['L\'outil nomme les deux versions « avant » et « après » dans l\'en-tête : passez donc le fichier cible explicitement à ', c('patch'), ', comme ci-dessus.'],
      ['Un correctif refusé laisse un fichier ', c('.rej'), ' : lisez-le et appliquez la modification à la main.'],
      ['Au-delà de deux ', t('serveurs', 'client-serveur'), ', un outil de gestion de configuration (Ansible, par exemple) évite la dérive entre machines.'],
    ],
  },
  {
    id: 'diff-espaces-fin-ligne',
    tool: 'diff',
    title: 'Deux fichiers identiques à l\'œil, mais toutes les lignes diffèrent',
    level: 'intermédiaire',
    keywords: ['espaces', 'crlf', 'fins de ligne', 'whitespace', 'cat -A'],
    context: [
      p('Une configuration retouchée dans un éditeur Windows est comparée à l\'originale : à l\'écran rien ne change, mais ', c('diff'), ' sur le ', t('serveur', 'client-serveur'), ' signale des dizaines de lignes modifiées.'),
    ],
    steps: [
      ['Collez les deux versions dans le ', go('diff', 'comparateur'), ' : les fins de ligne Windows (CRLF, retour chariot puis saut de ligne) sont normalisées, elles ne comptent donc pas.'],
      ['S\'il reste des différences invisibles, cochez « Ignorer les espaces de fin de ligne » : si elles disparaissent, ce sont des espaces ou tabulations en fin de ligne.'],
      ['Sur le serveur, confirmez avec ', c('cat -A fichier'), ' : un ', c('^M'), ' en fin de ligne trahit un CRLF, un espace avant le ', c('$'), ' une espace de fin.'],
    ],
    interpretation: [
      p('Pour GNU ', t('diff', 'diff'), ', un caractère invisible est un caractère comme un autre. Les options ', c('--strip-trailing-cr'), ' (fins de ligne Windows) et ', c('-Z'), ' (espaces de fin) donnent la même lecture que l\'outil.'),
      p('Certains logiciels refusent un fichier en CRLF (scripts ', t('shell', 'cli'), ' : « bad interpreter »). Convertissez avec ', c('sed -i \'s/\\r$//\' fichier'), ' après sauvegarde.'),
    ],
    pitfalls: [
      ['Ne cochez pas l\'option pour un fichier où les espaces comptent (Makefile, YAML) : une tabulation remplacée par des espaces y change le sens.'],
      ['Configurez l\'éditeur Windows en fins de ligne LF pour les fichiers destinés à Linux.'],
    ],
  },
];

/* ================================================================== */
/* SSH                                                                 */
/* ================================================================== */

const SSH: readonly Scenario[] = [
  {
    id: 'ssh-premiere-cle',
    tool: 'ssh',
    title: 'Créer sa première clé Ed25519 et l\'installer sur un serveur',
    level: 'débutant',
    keywords: ['ssh-keygen', 'ed25519', 'ssh-copy-id', 'authorized_keys', 'phrase de passe'],
    context: [
      p('Vous administrez le ', t('serveur', 'client-serveur'), ' ', c('srv01.example.com'), ' (', c('192.0.2.10'), ') avec le compte ', c('alice'), ', aujourd\'hui par mot de passe. Vous voulez passer à l\'', t('authentification', 'authentification'), ' par clé ', t('SSH', 'ssh'), ' de type ', t('Ed25519', 'ed25519'), ', depuis votre poste ', t('client', 'client-serveur'), '.'),
    ],
    steps: [
      ['Dans l\'', go('ssh', 'outil SSH'), ', section « Clé SSH (poste client) », gardez « Ed25519 (recommandé) », puis renseignez « Compte sur le serveur » (', c('alice'), ') et « Serveur » (', c('srv01.example.com'), ').'],
      ['Exécutez le bloc « 1. Générer la paire de clés (poste client) » sur VOTRE poste et choisissez une phrase de passe quand ', c('ssh-keygen'), ' la demande.'],
      ['Installez la clé avec le bloc 2 (Linux, macOS) ou « 2 bis » (Windows, PowerShell), puis appliquez les blocs 3 et 4 (permissions).'],
      ['Testez avec le bloc « 5. Tester la connexion par clé uniquement » : il interdit le repli sur le mot de passe.'],
    ],
    interpretation: [
      p('La ', t('clé privée', 'cle-publique'), ' reste sur votre poste, ', t('chiffrée', 'chiffrement'), ' par la phrase de passe ; seule la clé publique part sur le ', t('serveur', 'client-serveur'), ', dans ', c('~/.ssh/authorized_keys'), '. À la connexion, le serveur vérifie que vous détenez la clé privée sans qu\'elle ne transite jamais.'),
      p('Le type Ed25519 offre des clés courtes, rapides et sans paramètre à mal choisir.'),
    ],
    pitfalls: [
      ['À la première connexion, comparez l\'', t('empreinte', 'hash'), ' affichée avec celle que donne l\'administrateur du serveur (', c('ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub'), ') avant de répondre « yes ».'],
      ['Ne générez jamais la clé sur le serveur ou sur un site web, et ne copiez jamais la clé privée sur une autre machine.'],
      ['Pour ne pas retaper la phrase de passe, chargez la clé dans l\'agent (', c('ssh-add'), ') plutôt que de la supprimer.'],
    ],
  },
  {
    id: 'ssh-couper-mots-de-passe',
    tool: 'ssh',
    title: 'Désactiver les mots de passe SSH sans se verrouiller dehors',
    level: 'intermédiaire',
    keywords: ['passwordauthentication', 'allowusers', 'sshd -t', 'drop-in', 'sshd_config.d'],
    context: [
      p('La connexion par clé fonctionne pour ', c('alice'), ' sur ', c('srv01.example.com'), '. Il reste à refuser les mots de passe et la connexion directe de ', t('root', 'sudo'), ', sans perdre l\'accès à ce ', t('serveur', 'client-serveur'), ' distant.'),
    ],
    steps: [
      ['Dans la section « Durcissement du serveur (sshd) », gardez « Fichier de configuration » sur ', c('00-hardening.conf'), ', saisissez ', c('alice'), ' dans « Comptes autorisés (AllowUsers) » et dans « Compte avec lequel vous vous connectez ».'],
      ['Lisez l\'« Analyse » : aucun « Risque de verrouillage » ne doit apparaître.'],
      ['Ouvrez une session de secours et gardez-la ouverte, puis suivez le bloc « Appliquer sans se couper l\'accès » : écriture du fichier, contrôle par ', c('sshd -t'), ', rechargement.'],
      ['Depuis un NOUVEAU ', t('terminal', 'cli'), ', reconnectez-vous ; puis exécutez « Vérifier la configuration effective ».'],
    ],
    interpretation: [
      p('Pour la plupart des directives, ', c('sshd'), ' retient la PREMIÈRE valeur lue, et les fichiers de ', c('/etc/ssh/sshd_config.d/'), ' sont lus par ordre alphabétique. Un fichier ', c('00-…'), ' passe donc avant le ', c('50-cloud-init.conf'), ' d\'Ubuntu, qui réactive souvent ', c('PasswordAuthentication yes'), '.'),
      p(c('sudo sshd -T | grep -i passwordauthentication'), ' affiche la valeur réellement appliquée : c\'est elle qui fait foi, pas le contenu d\'un fichier.'),
    ],
    pitfalls: [
      ['Ne fermez la session de secours qu\'après une reconnexion réussie : elle reste valide même si la nouvelle configuration vous bloque.'],
      ['Un compte absent d\'AllowUsers est refusé même avec une clé valide : ajoutez tous les administrateurs, et un compte de secours.'],
      ['Gardez un accès hors bande (console de l\'hébergeur ou de l\'hyperviseur) pour le jour où tout échoue.'],
    ],
  },
  {
    id: 'ssh-changer-port',
    tool: 'ssh',
    title: 'Changer le port d\'écoute de SSH',
    level: 'avancé',
    keywords: ['port 2222', 'selinux', 'semanage', 'ssh.socket', 'ufw'],
    context: [
      p('Pour réduire le bruit des robots dans les journaux, l\'équipe veut déplacer ', t('SSH', 'ssh'), ' du ', t('port'), ' 22 vers le port 2222 sur ', c('srv01.example.com'), '.'),
    ],
    steps: [
      ['Saisissez ', c('2222'), ' dans « Port d\'écoute » et « Port SSH » de l\'', go('ssh', 'outil SSH'), ' : les commandes de test intègrent ', c('-p 2222'), '.'],
      ['Lisez l\'analyse « Changement de port (2222) : trois étapes à ne pas oublier » et ouvrez d\'abord le port dans le ', t('pare-feu'), ', par exemple avec le ', go('firewall', 'générateur de pare-feu'), ' ou ', c('sudo ufw allow 2222/tcp'), '.'],
      ['Sous RHEL avec SELinux : ', c('sudo semanage port -a -t ssh_port_t -p tcp 2222'), '. Sous Ubuntu 22.10 et plus : ', c('sudo systemctl daemon-reload'), ' puis ', c('sudo systemctl restart ssh.socket'), '.'],
      ['Testez ', c('ssh -p 2222 alice@srv01.example.com'), ' depuis un nouveau ', t('terminal', 'cli'), ' AVANT de fermer le port 22 dans le pare-feu.'],
    ],
    interpretation: [
      p('Changer de port fait disparaître la majorité des tentatives automatiques, qui ne visent que le 22 : les journaux deviennent lisibles. Ce n\'est pas une protection : un balayage de ports trouve le service en quelques secondes. La sécurité vient des clés et de l\'absence de mot de passe.'),
      callout('info', 'Port non privilégié', 'Au-delà de 1023, n\'importe quel compte local peut ouvrir le port si sshd s\'arrête. Le ', t('client', 'client-serveur'), ' le détecterait (', t('empreinte', 'hash'), ' d\'', t('hôte', 'hote'), ' différente), à condition de ne jamais ignorer cet avertissement.'),
    ],
    pitfalls: [
      ['Fermer le 22 avant d\'avoir testé le 2222 coupe l\'accès : gardez les deux ouverts pendant la transition.'],
      ['Sur Ubuntu récent, sshd est démarré par ', c('ssh.socket') ,' : sans redémarrage de cette unité, le service continue d\'écouter sur 22.'],
      ['Ajoutez ', c('Port 2222'), ' dans ', c('~/.ssh/config'), ' (bloc ', c('Host srv01.example.com'), ') pour ne plus taper ', c('-p'), '.'],
    ],
  },
];

/* ================================================================== */
/* Secrets et identifiants                                             */
/* ================================================================== */

const SECRETS: readonly Scenario[] = [
  {
    id: 'secrets-compte-service',
    tool: 'secrets',
    title: 'Générer le mot de passe d\'un compte de service',
    level: 'débutant',
    keywords: ['mot de passe', 'base de données', 'compte de service', 'coffre-fort', 'aléa'],
    context: [
      p('Une application doit se connecter à sa base de données avec un compte dédié. Personne ne tapera ce mot de passe : il sera stocké dans un coffre-fort de mots de passe et injecté dans la configuration au déploiement.'),
    ],
    steps: [
      ['Dans le ', go('secrets', 'générateur de secrets'), ', gardez « Mot de passe », portez « Longueur » à 32 et laissez les quatre types de caractères cochés.'],
      ['Cliquez sur « Générer » et lisez la formule d\'', t('entropie', 'entropie'), ' affichée sous le résultat.'],
      ['Copiez le mot de passe directement dans le coffre-fort, puis dans la configuration de la base ; ne le collez nulle part ailleurs.'],
    ],
    interpretation: [
      p('Chaque caractère est tiré par ', c('crypto.getRandomValues'), ', le générateur cryptographique du navigateur, sans biais de modulo. Avec 90 caractères possibles, 32 caractères donnent environ 207 ', t('bits', 'bit'), ' : bien au-delà du seuil « fort » (', String(STRENGTH_THRESHOLDS.fort), ' bits).'),
    ],
    pitfalls: [
      ['Certains symboles (', c('$'), ', ', c('#'), ', ', c('&'), ', ', c(';'), ') cassent un fichier ', c('.env'), ', une URL de connexion ou une commande ', t('shell', 'cli'), '. Si le mot de passe doit y figurer, préférez une « Clé technique (aléa brut) » en ', t('Base64URL', 'base64url'), '.'],
      ['Ne versionnez jamais ce secret dans git, même dans un dépôt privé : l\'historique le conserve après suppression.'],
      ['Le presse-papiers peut être lu par d\'autres programmes et synchronisé entre appareils : videz-le après usage.'],
    ],
  },
  {
    id: 'secrets-phrase-maitresse',
    tool: 'secrets',
    title: 'Choisir le mot de passe maître d\'un coffre-fort',
    level: 'débutant',
    keywords: ['phrase de passe', 'diceware', 'mot de passe maître', 'keepassxc', 'anssi'],
    context: [
      p('Vous adoptez un gestionnaire de mots de passe. Son mot de passe maître est le seul que vous devrez retenir : il doit être très robuste ET mémorisable. Votre première idée est ', c('Azerty2024!'), '.'),
    ],
    steps: [
      ['Dans « Analyser un mot de passe » du ', go('secrets', 'générateur de secrets'), ', saisissez votre idée : constats « Suite prévisible (abcd, 1234, azer…) » et « Contient une année ».'],
      ['Dans le « Générateur », choisissez « Phrase de passe » et réglez « Nombre de mots » sur 8.'],
      ['Générez plusieurs fois jusqu\'à obtenir une phrase qui vous évoque une image, puis apprenez-la sur quelques jours.'],
    ],
    interpretation: [
      p('Le calcul d\'', t('entropie', 'entropie'), ' affiché pour ', c('Azerty2024!'), ' est un maximum théorique : un attaquant essaie d\'abord les suites de clavier et les années, et ce mot de passe tombe très vite.'),
      p('Chaque mot tiré dans une liste de ', String(WORDLIST.length), ' mots apporte ', frNumber(WORD_BITS, 2), ' ', t('bits', 'bit'), '. La force vient du tirage aléatoire, pas de l\'originalité des mots.'),
      table('Phrase de passe : nombre de mots et force', ['Mots', 'Bits', 'Usage'], [
        ['6', bits(6), 'Insuffisant pour un mot de passe maître'],
        ['8', bits(8), 'Recommandé pour un coffre-fort'],
        ['10', bits(10), 'Secret à très longue durée de vie'],
      ]),
    ],
    pitfalls: [
      ['Ne choisissez pas vous-même les mots ni leur ordre : une phrase « inventée » (citation, paroles) est bien plus faible que son nombre de mots ne le laisse croire.'],
      ['Un coffre-fort est un logiciel tiers : vérifiez sa provenance, ses mises à jour et l\'emplacement de la base ', t('chiffrée', 'chiffrement'), ' (KeePassXC la garde en local).'],
      ['Notez la phrase sur papier, rangée en lieu sûr, le temps de la mémoriser, puis détruisez la note.'],
    ],
  },
  {
    id: 'secrets-uuid-ou-cle',
    tool: 'secrets',
    title: 'Un UUID peut-il servir de clé d\'API ?',
    level: 'intermédiaire',
    keywords: ['uuid', 'uuid v7', 'clé api', 'jeton', 'base64url', 'horodatage'],
    context: [
      p('Une application génère ses clés d\'', t('API', 'api'), ' sous forme d\'', t('UUID', 'uuid'), '. Dans un journal, vous relevez la clé ', c('017f22e2-79b0-7cc3-98c4-dc0c0c07398f'), '. Est-ce un secret suffisant ?'),
    ],
    steps: [
      ['Collez la valeur dans « Inspecter un UUID » du ', go('secrets', 'générateur de secrets'), '.'],
      ['Lisez « Version » (7) et « Date de création » : 22 février 2022, 19:22:22 UTC. L\'identifiant révèle l\'instant où la clé a été émise.'],
      ['Dans le « Générateur », choisissez « Clé technique (aléa brut) », « Taille » 256 ', t('bits', 'bit'), ' et « Encodage » ', t('Base64URL', 'base64url'), ' : c\'est le format adapté à une clé d\'API.'],
    ],
    interpretation: [
      table('Identifiant ou secret ?', ['Type', 'Aléa', 'Usage'], [
        ['UUID v7', '74 bits, et un horodatage lisible', 'Clé primaire de base de données triable'],
        ['UUID v4', '122 bits', 'Identifiant unique, pas un secret'],
        ['Clé technique 256 bits', '256 bits', [t('Jeton', 'jeton'), ' d\'accès, clé d\'API, lien de réinitialisation']],
      ]),
      p('Un UUID est conçu pour être unique, pas imprévisible : rien n\'oblige une bibliothèque à utiliser un générateur cryptographique, et la v7 publie une partie de sa valeur. Pour un secret, tirez 256 bits avec un générateur cryptographique.'),
    ],
    pitfalls: [
      ['En ', t('ligne de commande', 'cli'), ', l\'équivalent est ', c('openssl rand -base64 32'), ' (OpenSSL est en général déjà installé sous Linux) ou, sous PowerShell 7, ', c('[Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))'), '.'],
      ['Une clé d\'API qui apparaît dans un journal est compromise : révoquez-la, puis corrigez la journalisation.'],
      ['Côté ', t('serveur', 'client-serveur'), ', stockez une ', t('empreinte', 'hash'), ' de la clé (', t('SHA-256', 'sha-256'), ' suffit pour 256 bits d\'aléa), jamais la clé elle-même.'],
    ],
  },
];

export const ADMIN_SCENARIOS: readonly Scenario[] = [...CHMOD, ...LVM, ...REGEX, ...DIFF, ...SSH, ...SECRETS];
