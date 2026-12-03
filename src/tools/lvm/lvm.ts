/**
 * Assistant LVM (Logical Volume Manager) : génère des séquences de commandes
 * ordonnées pour créer, étendre ou réduire un volume logique.
 *
 * Sécurité (invariant 7) : toute valeur interpolée dans une commande est
 * validée par liste blanche (noms LVM selon lvm(8) « VALID NAMES », chemins
 * /dev et points de montage restreints, tailles re-formatées). Une saisie
 * hors liste est REFUSÉE, jamais nettoyée.
 *
 * Logique pure, sans DOM.
 */
import { err, ok, quote, type Result } from '../../lib/result';

export type LvmMode = 'create' | 'extend' | 'reduce';
export type Filesystem = 'ext4' | 'xfs';

export const LVM_MODES: readonly LvmMode[] = ['create', 'extend', 'reduce'];
export const FILESYSTEMS: readonly Filesystem[] = ['ext4', 'xfs'];

export interface LvmInput {
  readonly mode: LvmMode;
  /** Disque ou partition à initialiser en volume physique (PV). */
  readonly device: string;
  /** Extension : ajouter d'abord un nouveau disque au groupe de volumes. */
  readonly addDevice: boolean;
  readonly vg: string;
  readonly lv: string;
  /** Création : taille du LV. Extension : quantité ajoutée. Réduction : taille FINALE. */
  readonly size: string;
  readonly fs: Filesystem;
  readonly mountPoint: string;
}

export interface CommandStep {
  readonly title: string;
  readonly commands: readonly string[];
  /** Explication courte de chaque commande et de ses options. */
  readonly explain: string;
}

export interface LvmPlan {
  readonly steps: readonly CommandStep[];
  readonly checks: readonly string[];
  readonly warnings: readonly string[];
  /** Avertissements bloquants à lire AVANT toute exécution (réduction, effacement). */
  readonly critical: readonly string[];
}

/* ------------------------------------------------------------------ */
/* Validation                                                          */
/* ------------------------------------------------------------------ */

const NAME = /^[A-Za-z0-9+_.][A-Za-z0-9+_.-]*$/;
const RESERVED_LV_PARTS = ['_cdata', '_cmeta', '_corig', '_mlog', '_mimage', '_pmspare', '_rimage', '_rmeta', '_tdata', '_tmeta', '_vorigin', '_vdata'];
export const NAME_MAX_LENGTH = 127;

/** Nom de VG ou de LV conforme à lvm(8), et sans caractère interprété par le shell. */
export function validateName(input: string, kind: 'vg' | 'lv'): Result<string> {
  const name = input.trim();
  const label = kind === 'vg' ? 'groupe de volumes' : 'volume logique';
  if (name === '') return err(`Nom du ${label} manquant.`);
  if (name.length > NAME_MAX_LENGTH) return err(`Nom du ${label} trop long (${NAME_MAX_LENGTH} caractères au maximum).`);
  if (!NAME.test(name)) {
    return err(`Nom du ${label} refusé ${quote(name)} : lettres non accentuées, chiffres et + _ . - uniquement, sans tiret en tête (règle de lvm(8)).`);
  }
  if (name === '.' || name === '..') return err(`« ${name} » est un nom réservé.`);
  if (kind === 'lv') {
    if (/^(snapshot|pvmove)/.test(name)) return err('Un nom de volume logique ne peut pas commencer par « snapshot » ni « pvmove » (réservés par LVM).');
    const reserved = RESERVED_LV_PARTS.find((part) => name.includes(part));
    if (reserved) return err(`Le nom ne peut pas contenir « ${reserved} » : suffixe réservé aux volumes internes de LVM.`);
  }
  return ok(name);
}

const DEVICE = /^\/dev\/[A-Za-z0-9][A-Za-z0-9_.-]*(?:\/[A-Za-z0-9][A-Za-z0-9_.-]*)*$/;

export function validateDevice(input: string): Result<string> {
  const device = input.trim();
  if (device === '') return err('Indiquez le périphérique, par exemple /dev/sdb.');
  if (!DEVICE.test(device) || device.includes('..')) {
    return err(`Périphérique refusé ${quote(device)} : chemin attendu sous /dev (ex. /dev/sdb, /dev/nvme1n1, /dev/vdb1), sans espace ni caractère spécial.`);
  }
  if (/^\/dev\/mapper\//.test(device) || /^\/dev\/dm-\d+$/.test(device)) {
    return err('Un volume /dev/mapper ou /dev/dm-N est déjà géré par le device-mapper (souvent un LV existant) : choisissez un disque ou une partition physique.');
  }
  return ok(device);
}

const MOUNT_POINT = /^\/(?:[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*)?$/;
/** Répertoires système : y monter un volume NEUF masquerait leur contenu. */
const SYSTEM_DIRS = new Set(['/', '/boot', '/etc', '/usr', '/bin', '/sbin', '/lib', '/lib64', '/proc', '/sys', '/dev', '/run', '/var', '/home', '/root', '/tmp']);

export function validateMountPoint(input: string, mode: LvmMode): Result<string> {
  const trimmed = input.trim();
  const path = trimmed === '/' ? '/' : trimmed.replace(/\/+$/, '');
  if (path === '') return err('Indiquez un point de montage, par exemple /srv/data.');
  if (!MOUNT_POINT.test(path) || path.split('/').some((part) => part === '.' || part === '..')) {
    return err(`Point de montage refusé ${quote(input)} : chemin absolu attendu (ex. /srv/data), lettres non accentuées, chiffres et _ . - uniquement.`);
  }
  if (mode === 'create' && SYSTEM_DIRS.has(path)) {
    return err(`Monter un volume neuf sur ${path} masquerait le contenu existant : choisissez un répertoire dédié (ex. /srv/data, /var/lib/app).`);
  }
  if (mode === 'reduce' && path === '/') {
    return err('La racine / ne peut pas être démontée pendant que le système tourne : une réduction se fait depuis un système de secours (live USB). L\'assistant ne génère pas cette procédure.');
  }
  return ok(path);
}

export type LvmSize =
  | { readonly kind: 'size'; readonly value: string; readonly mib: number }
  | { readonly kind: 'free'; readonly value: string };

const UNIT_MIB: Readonly<Record<string, number>> = { M: 1, G: 1024, T: 1024 * 1024 };

/**
 * « 10G », « 512M », « 1.5T », « 100%FREE ». Unités binaires de LVM
 * (M = Mio, G = Gio, T = Tio). Les suffixes « Go », « GiB », « GB » sont
 * acceptés et ramenés à la lettre unique comprise par LVM.
 */
export function parseSize(input: string, allowFree: boolean): Result<LvmSize> {
  const text = input.trim().replace(',', '.');
  if (text === '') return err('Indiquez une taille, par exemple 10G.');
  const free = /^(\d{1,3})%FREE$/i.exec(text);
  if (free) {
    const percent = Number(free[1]);
    if (!allowFree) return err('Ici, une taille exacte est obligatoire (ex. 20G) : « %FREE » n\'a pas de sens pour une réduction.');
    if (percent < 1 || percent > 100) return err('Le pourcentage d\'espace libre va de 1 à 100.');
    return ok({ kind: 'free', value: `${percent}%FREE` });
  }
  const match = /^(\d{1,7})(?:\.(\d{1,2}))?\s*([MGT])(?:i?[Bo])?$/i.exec(text);
  if (!match) return err(`Taille refusée ${quote(input)} : nombre suivi de M, G ou T (ex. 512M, 10G, 1.5T), ou 100%FREE.`);
  const unit = match[3]!.toUpperCase();
  const number = Number(`${match[1]}.${match[2] ?? '0'}`);
  if (number <= 0) return err('La taille doit être strictement positive.');
  const formatted = match[2] ? `${match[1]}.${match[2]}${unit}` : `${match[1]}${unit}`;
  return ok({ kind: 'size', value: formatted, mib: number * UNIT_MIB[unit]! });
}

/* ------------------------------------------------------------------ */
/* Génération                                                          */
/* ------------------------------------------------------------------ */

export const CHECK_COMMANDS: readonly string[] = [
  'lsblk -f',
  'sudo pvs',
  'sudo vgs',
  'sudo lvs',
];

const fstabPass = (fs: Filesystem): string => (fs === 'ext4' ? '0 2' : '0 0');
const mkfs = (fs: Filesystem, path: string): string => (fs === 'ext4' ? `sudo mkfs.ext4 ${path}` : `sudo mkfs.xfs ${path}`);

/** Disques souvent système : on avertit, sans bloquer (l'administrateur connaît sa machine). */
const LIKELY_SYSTEM_DISK = /^\/dev\/(sda|vda|xvda|nvme0n1)(p?\d+)?$/;

function collect(results: readonly Result<unknown>[]): string[] {
  return results.flatMap((r) => (r.ok ? [] : [r.error]));
}

export function generateLvm(input: LvmInput): Result<LvmPlan> {
  const vg = validateName(input.vg, 'vg');
  const lv = validateName(input.lv, 'lv');
  const needsDevice = input.mode === 'create' || (input.mode === 'extend' && input.addDevice);
  const device = needsDevice ? validateDevice(input.device) : ok('');
  const size = parseSize(input.size, input.mode !== 'reduce');
  const mount = validateMountPoint(input.mountPoint, input.mode);
  const errors = collect([device, vg, lv, size, mount]);
  if (!vg.ok || !lv.ok || !device.ok || !size.ok || !mount.ok) return err(errors.join('\n'));

  const lvPath = `/dev/${vg.value}/${lv.value}`;
  const steps: CommandStep[] = [];
  const warnings: string[] = [];
  const critical: string[] = [];
  const checks = [...CHECK_COMMANDS, `df -hT ${mount.value}`];

  if (needsDevice && LIKELY_SYSTEM_DISK.test(device.value)) {
    warnings.push(`${device.value} est souvent le disque système (celui qui porte /). Vérifiez avec lsblk -f qu'il s'agit bien du disque vide prévu.`);
  }
  if (needsDevice) {
    critical.push(`pvcreate écrit une étiquette LVM au début de ${device.value} : toute donnée ou table de partitions présente devient inaccessible. Contrôlez d'abord avec « lsblk -f » et « sudo wipefs ${device.value} » (sans option, wipefs ne fait que lister les signatures).`);
  }

  switch (input.mode) {
    case 'create': {
      const sizeFlag = size.value.kind === 'free' ? `-l ${size.value.value}` : `-L ${size.value.value}`;
      steps.push(
        {
          title: '1. Repérer le disque (lecture seule)',
          commands: ['lsblk -f', `sudo wipefs ${device.value}`],
          explain: 'lsblk -f liste disques, partitions et systèmes de fichiers existants. wipefs sans option affiche les signatures présentes sans rien effacer.',
        },
        {
          title: '2. Initialiser le volume physique (PV)',
          commands: [`sudo pvcreate ${device.value}`],
          explain: 'pvcreate prépare le disque pour LVM en y écrivant un en-tête de métadonnées.',
        },
        {
          title: '3. Créer le groupe de volumes (VG)',
          commands: [`sudo vgcreate ${vg.value} ${device.value}`],
          explain: `vgcreate rassemble un ou plusieurs PV dans un réservoir d'espace nommé ${vg.value}.`,
        },
        {
          title: '4. Créer le volume logique (LV)',
          commands: [`sudo lvcreate -n ${lv.value} ${sizeFlag} ${vg.value}`],
          explain: size.value.kind === 'free'
            ? `-n nomme le volume ; -l ${size.value.value} attribue tout l'espace encore libre du VG (en extents, les blocs d'allocation de LVM).`
            : `-n nomme le volume ; -L ${size.value.value} fixe sa taille (unités binaires : G = Gio).`,
        },
        {
          title: `5. Formater en ${input.fs}`,
          commands: [mkfs(input.fs, lvPath)],
          explain: `Le volume apparaît sous ${lvPath} (lien vers /dev/mapper/${vg.value.replace(/-/g, '--')}-${lv.value.replace(/-/g, '--')}). mkfs crée le système de fichiers : à ne lancer que sur un volume neuf.`,
        },
        {
          title: '6. Monter et rendre le montage permanent',
          commands: [
            `sudo mkdir -p ${mount.value}`,
            `sudo mount ${lvPath} ${mount.value}`,
            'sudo cp /etc/fstab /etc/fstab.bak',
            `echo "UUID=$(sudo blkid -s UUID -o value ${lvPath}) ${mount.value} ${input.fs} defaults ${fstabPass(input.fs)}" | sudo tee -a /etc/fstab`,
            'sudo findmnt --verify',
          ],
          explain: 'La ligne /etc/fstab désigne le volume par son UUID (identifiant stable). La copie fstab.bak permet de revenir en arrière ; findmnt --verify contrôle la syntaxe AVANT le prochain redémarrage (une erreur dans fstab peut bloquer le démarrage).',
        },
      );
      if (size.value.kind === 'free') warnings.push('100%FREE ne laisse aucune réserve dans le VG : plus de place pour un instantané (snapshot) ni pour agrandir un autre volume. Gardez souvent 10 à 20 % libres.');
      break;
    }
    case 'extend': {
      const sizeFlag = size.value.kind === 'free' ? `-l +${size.value.value}` : `-L +${size.value.value}`;
      if (input.addDevice) {
        steps.push(
          {
            title: '1. Repérer le nouveau disque (lecture seule)',
            commands: ['lsblk -f', `sudo wipefs ${device.value}`],
            explain: 'Vérifiez que le disque ajouté est vide et que ce n\'est pas un disque déjà utilisé.',
          },
          {
            title: '2. Initialiser le nouveau PV',
            commands: [`sudo pvcreate ${device.value}`],
            explain: 'Le nouveau disque devient un volume physique LVM.',
          },
          {
            title: '3. L\'ajouter au groupe de volumes',
            commands: [`sudo vgextend ${vg.value} ${device.value}`, `sudo vgs ${vg.value}`],
            explain: 'vgextend agrandit le réservoir ; la colonne VFree de vgs montre l\'espace désormais disponible.',
          },
        );
      } else {
        steps.push({
          title: '1. Vérifier l\'espace libre du groupe de volumes',
          commands: [`sudo vgs ${vg.value}`],
          explain: 'La colonne VFree doit être supérieure ou égale à la quantité ajoutée. Sinon, cochez « Ajouter un nouveau disque ».',
        });
      }
      steps.push({
        title: `${input.addDevice ? '4' : '2'}. Agrandir le LV ET le système de fichiers`,
        commands: [`sudo lvresize -r ${sizeFlag} ${lvPath}`, `df -hT ${mount.value}`],
        explain: `Le « + » ajoute de l'espace (sans lui, la valeur serait la taille finale). -r (--resizefs) agrandit aussi le système de fichiers dans la foulée (resize2fs pour ext4, xfs_growfs pour XFS), à chaud, sans démonter.`,
      });
      warnings.push('Sans -r, le volume grandit mais le système de fichiers garde son ancienne taille : df n\'affiche aucun gain. Rattrapage : resize2fs (ext4) ou xfs_growfs (XFS).');
      break;
    }
    case 'reduce': {
      critical.push(
        'Réduire un volume peut DÉTRUIRE des données. Sauvegardez d\'abord et vérifiez que la sauvegarde se relit.',
        'La taille saisie est la taille FINALE du volume, pas la quantité retirée. Elle doit rester supérieure à l\'espace occupé (colonne « Utilisé » de df -h), avec une marge.',
      );
      if (input.fs === 'xfs') {
        critical.push('XFS ne peut PAS être réduit : aucun outil ne sait diminuer sa taille. Seule voie : sauvegarder, recréer un volume plus petit, reformater, restaurer.');
        steps.push(
          {
            title: '1. Sauvegarder le contenu (XFS)',
            commands: ['sudo mkdir -p /backup', `sudo xfsdump -l 0 -L ${lv.value} -M sauvegarde -f /backup/${lv.value}.xfsdump ${mount.value}`],
            explain: 'xfsdump copie le système de fichiers dans un fichier. /backup doit se trouver sur un AUTRE disque que le volume à recréer.',
          },
          {
            title: '2. Démonter et recréer le volume plus petit',
            commands: [
              `sudo umount ${mount.value}`,
              `sudo lvremove ${lvPath}`,
              `sudo lvcreate -n ${lv.value} -L ${size.value.value} ${vg.value}`,
              mkfs('xfs', lvPath),
            ],
            explain: 'lvremove supprime définitivement l\'ancien volume (confirmation demandée). Le nouveau volume reçoit un nouvel UUID : la ligne /etc/fstab doit être mise à jour.',
          },
          {
            title: '3. Remonter et restaurer',
            commands: [
              `sudo mount ${lvPath} ${mount.value}`,
              `sudo xfsrestore -f /backup/${lv.value}.xfsdump ${mount.value}`,
              `sudo blkid -s UUID -o value ${lvPath}`,
              'sudo findmnt --verify',
            ],
            explain: 'Reportez le nouvel UUID dans /etc/fstab (sudoedit /etc/fstab), puis vérifiez la syntaxe avec findmnt --verify.',
          },
        );
      } else {
        steps.push(
          {
            title: '1. Contrôler l\'occupation et sauvegarder',
            commands: [`df -hT ${mount.value}`, `sudo lvs ${vg.value}`],
            explain: `L'espace utilisé doit tenir largement dans ${size.value.value}. Sauvegardez avant de continuer.`,
          },
          {
            title: '2. Démonter le système de fichiers',
            commands: [`sudo umount ${mount.value}`],
            explain: 'ext4 ne se réduit que démonté. En cas de « target is busy », trouvez les processus qui l\'utilisent avec « sudo fuser -vm ' + mount.value + ' ».',
          },
          {
            title: '3. Réduire système de fichiers PUIS volume, en une commande',
            commands: [`sudo lvreduce -r -L ${size.value.value} ${lvPath}`],
            explain: `Sans « - » devant la taille, ${size.value.value} est la taille finale. -r lance dans le bon ordre e2fsck -f (vérification), resize2fs (réduction du système de fichiers) puis la réduction du volume. Inverser cet ordre à la main tronque les données.`,
          },
          {
            title: '4. Remonter et vérifier',
            commands: [`sudo mount ${lvPath} ${mount.value}`, `df -hT ${mount.value}`],
            explain: 'df doit afficher la nouvelle taille ; vérifiez que vos fichiers sont lisibles.',
          },
        );
      }
      break;
    }
  }

  return ok({ steps, checks, warnings, critical });
}

/** Commandes à plat (pour « Copier tout »). Les titres deviennent des commentaires shell. */
export function planToScript(plan: LvmPlan): string {
  return plan.steps.map((step) => [`# ${step.title}`, ...step.commands].join('\n')).join('\n\n');
}
