import { describe, expect, it } from 'vitest';
import { generateLvm, parseSize, planToScript, validateDevice, validateMountPoint, validateName, type LvmInput } from './lvm';

const BASE: LvmInput = {
  mode: 'create', device: '/dev/sdb', addDevice: true, vg: 'vg_data', lv: 'lv_web', size: '10G', fs: 'ext4', mountPoint: '/srv/web',
};

const plan = (over: Partial<LvmInput>) => {
  const r = generateLvm({ ...BASE, ...over });
  if (!r.ok) throw new Error(r.error);
  return r.value;
};
const allCommands = (over: Partial<LvmInput>) => plan(over).steps.flatMap((s) => s.commands);

describe('lvm : validation des noms (lvm(8) VALID NAMES)', () => {
  it.each(['vg_data', 'vg-data', 'data.01', 'VG+1'])('accepte %s', (name) => expect(validateName(name, 'vg').ok).toBe(true));
  it.each(['', '-vg', 'vg data', 'vg;rm', '$(id)', 'vgé', '.', '..', 'a'.repeat(128)])('refuse %j', (name) => {
    expect(validateName(name, 'vg').ok).toBe(false);
  });
  it.each(['snapshot1', 'pvmove0', 'web_tdata', 'x_rimage_1'])('refuse le nom de LV réservé %s', (name) => {
    expect(validateName(name, 'lv').ok).toBe(false);
  });
});

describe('lvm : périphériques et montages', () => {
  it.each(['/dev/sdb', '/dev/nvme1n1', '/dev/vdb1', '/dev/disk/by-id/wwn-0x5000'])('accepte %s', (d) => expect(validateDevice(d).ok).toBe(true));
  it.each(['sdb', '/dev/sdb;reboot', '/dev/../etc/passwd', '/dev/sd b', '/dev/mapper/vg-lv', '/dev/dm-0', ''])('refuse %j', (d) => {
    expect(validateDevice(d).ok).toBe(false);
  });
  it('refuse de monter un volume NEUF sur un répertoire système', () => {
    for (const path of ['/', '/home', '/var', '/etc']) expect(validateMountPoint(path, 'create').ok, path).toBe(false);
    expect(validateMountPoint('/srv/data/', 'create')).toEqual({ ok: true, value: '/srv/data' });
  });
  it('autorise l\'extension de / ou /home, mais pas la réduction de / à chaud', () => {
    expect(validateMountPoint('/', 'extend').ok).toBe(true);
    expect(validateMountPoint('/home', 'reduce').ok).toBe(true);
    expect(validateMountPoint('/', 'reduce').ok).toBe(false);
  });
  it.each(['srv', '/srv/../etc', '/srv/my data', '/srv/$HOME'])('refuse le point de montage %j', (p) => {
    expect(validateMountPoint(p, 'create').ok).toBe(false);
  });
});

describe('lvm : tailles', () => {
  it.each([
    ['10G', '10G'], ['512m', '512M'], ['1,5T', '1.5T'], ['20 GiB', '20G'], ['20Go', '20G'],
  ])('normalise %s en %s', (input, expected) => {
    const r = parseSize(input, true);
    expect(r.ok && r.value.value).toBe(expected);
  });
  it('accepte 100%FREE sauf pour une réduction', () => {
    expect(parseSize('100%FREE', true)).toEqual({ ok: true, value: { kind: 'free', value: '100%FREE' } });
    expect(parseSize('100%FREE', false).ok).toBe(false);
  });
  it.each(['', '10', '10K', '-5G', '0G', '101%FREE', '10G; reboot'])('refuse %j', (s) => expect(parseSize(s, true).ok).toBe(false));
});

describe('lvm : création', () => {
  it('enchaîne pvcreate, vgcreate, lvcreate, mkfs puis montage par UUID', () => {
    const cmds = allCommands({});
    const order = ['sudo pvcreate /dev/sdb', 'sudo vgcreate vg_data /dev/sdb', 'sudo lvcreate -n lv_web -L 10G vg_data', 'sudo mkfs.ext4 /dev/vg_data/lv_web'];
    const positions = order.map((c) => cmds.indexOf(c));
    expect(positions.every((p) => p >= 0)).toBe(true);
    expect([...positions].sort((a, b) => a - b)).toEqual(positions);
    expect(cmds.some((c) => c.includes('UUID=$(sudo blkid -s UUID -o value /dev/vg_data/lv_web) /srv/web ext4 defaults 0 2'))).toBe(true);
    expect(cmds).toContain('sudo findmnt --verify');
  });
  it('utilise -l pour un pourcentage et mkfs.xfs pour XFS', () => {
    const cmds = allCommands({ size: '100%FREE', fs: 'xfs' });
    expect(cmds).toContain('sudo lvcreate -n lv_web -l 100%FREE vg_data');
    expect(cmds).toContain('sudo mkfs.xfs /dev/vg_data/lv_web');
  });
  it('avertit avant d\'effacer et signale un disque souvent système', () => {
    expect(plan({}).critical.some((c) => c.includes('pvcreate'))).toBe(true);
    expect(plan({ device: '/dev/sda' }).warnings.some((w) => w.includes('/dev/sda'))).toBe(true);
  });
  it('regroupe toutes les erreurs de saisie', () => {
    const r = generateLvm({ ...BASE, vg: '-x', lv: 'snapshot', size: 'beaucoup' });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error.split('\n')).toHaveLength(3);
  });
});

describe('lvm : extension', () => {
  it('ajoute un disque puis agrandit avec lvresize -r -L +', () => {
    const cmds = allCommands({ mode: 'extend', device: '/dev/sdc', size: '5G', mountPoint: '/' });
    expect(cmds).toContain('sudo vgextend vg_data /dev/sdc');
    expect(cmds).toContain('sudo lvresize -r -L +5G /dev/vg_data/lv_web');
  });
  it('sans nouveau disque, ignore le périphérique et vérifie VFree', () => {
    const cmds = allCommands({ mode: 'extend', addDevice: false, device: 'n/importe', size: '100%FREE' });
    expect(cmds.some((c) => c.includes('pvcreate'))).toBe(false);
    expect(cmds).toContain('sudo lvresize -r -l +100%FREE /dev/vg_data/lv_web');
  });
});

describe('lvm : réduction', () => {
  it('ext4 : démonte puis lvreduce -r vers une taille finale', () => {
    const p = plan({ mode: 'reduce', size: '20G' });
    const cmds = p.steps.flatMap((s) => s.commands);
    expect(cmds.indexOf('sudo umount /srv/web')).toBeLessThan(cmds.indexOf('sudo lvreduce -r -L 20G /dev/vg_data/lv_web'));
    expect(cmds.some((c) => c.includes('pvcreate'))).toBe(false);
    expect(p.critical.some((c) => c.includes('Sauvegardez'))).toBe(true);
  });
  it('XFS : refuse la réduction directe et propose sauvegarde, recréation, restauration', () => {
    const p = plan({ mode: 'reduce', fs: 'xfs', size: '20G' });
    const script = planToScript(p);
    expect(p.critical.some((c) => c.includes('XFS ne peut PAS être réduit'))).toBe(true);
    expect(script).not.toContain('lvreduce');
    expect(script).toContain('xfsdump');
    expect(script).toContain('xfsrestore');
  });
});
