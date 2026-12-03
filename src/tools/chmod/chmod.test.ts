import { describe, expect, it } from 'vitest';
import {
  SGID, STICKY, SUID, analyzeMode, analyzeUmask, applyUmask, chmodCommands, digitOf, hasBit, parseOctal,
  parseSymbolic, parseUmask, permBit, toChmodSymbolic, toOctal, toSymbolic, validatePath, withBit,
} from './chmod';

const value = <T>(r: { ok: true; value: T } | { ok: false; error: string }): T => {
  if (!r.ok) throw new Error(r.error);
  return r.value;
};

describe('chmod : bits', () => {
  it('place r=4, w=2, x=1 pour u, g, o', () => {
    expect(permBit('u', 'r')).toBe(0o400);
    expect(permBit('g', 'w')).toBe(0o020);
    expect(permBit('o', 'x')).toBe(0o001);
    expect([SUID, SGID, STICKY]).toEqual([0o4000, 0o2000, 0o1000]);
  });
  it('active et désactive un bit sans toucher aux autres', () => {
    expect(withBit(0o755, SUID, true)).toBe(0o4755);
    expect(withBit(0o4755, SUID, false)).toBe(0o755);
    expect(withBit(0o755, permBit('o', 'x'), false)).toBe(0o754);
    expect(hasBit(0o1777, STICKY)).toBe(true);
    expect(digitOf(0o750, 'g')).toBe(5);
  });
});

describe('chmod : notation octale', () => {
  it.each([
    ['755', 0o755], ['0755', 0o755], ['4755', 0o4755], ['1777', 0o1777], ['0o644', 0o644], ['7', 0o7], [' 600 ', 0o600],
  ])('lit %s', (input, expected) => expect(value(parseOctal(input))).toBe(expected));
  it.each(['', '789', '12345', 'rwx', '-755', '0x1ff'])('refuse %j', (input) => expect(parseOctal(input).ok).toBe(false));
  it('écrit toujours 4 chiffres', () => {
    expect(toOctal(0o755)).toBe('0755');
    expect(toOctal(0o4755)).toBe('4755');
    expect(toOctal(0)).toBe('0000');
  });
});

describe('chmod : notation symbolique', () => {
  it.each([
    [0o755, 'rwxr-xr-x'],
    [0o644, 'rw-r--r--'],
    [0o4755, 'rwsr-xr-x'],
    [0o4644, 'rwSr--r--'],
    [0o2775, 'rwxrwsr-x'],
    [0o1777, 'rwxrwxrwt'],
    [0o1776, 'rwxrwxrwT'],
    [0o000, '---------'],
  ])('%o s\'affiche %s', (mode, symbolic) => {
    expect(toSymbolic(mode)).toBe(symbolic);
    expect(value(parseSymbolic(symbolic))).toBe(mode);
  });
  it('accepte la sortie de ls -l (type en tête, ACL, SELinux)', () => {
    expect(value(parseSymbolic('drwxrwxrwt'))).toBe(0o1777);
    expect(value(parseSymbolic('-rw-r-----+'))).toBe(0o640);
    expect(value(parseSymbolic('-rwxr-xr-x.'))).toBe(0o755);
  });
  it.each(['rwx', 'rwxr-xr-xx', 'xwrr-xr-x', 'rwx-r-xr-x', 'rwtr-xr-x', 'rwxr-xr-s', 'qrwxr-xr-x'])('refuse %s', (input) => {
    expect(parseSymbolic(input).ok).toBe(false);
  });
  it('accepte SGID et sticky ensemble', () => expect(value(parseSymbolic('rwxr-sr-t'))).toBe(0o3755));
  it('produit la forme absolue acceptée par chmod', () => {
    expect(toChmodSymbolic(0o755)).toBe('u=rwx,g=rx,o=rx');
    expect(toChmodSymbolic(0o4750)).toBe('u=rwxs,g=rx,o=');
    expect(toChmodSymbolic(0o1777)).toBe('u=rwx,g=rwx,o=rwxt');
  });
});

describe('chmod : commandes', () => {
  it('génère les deux formes et la vérification par stat', () => {
    const cmd = value(chmodCommands(0o640, '/etc/app/config.yml', false));
    expect(cmd.octal).toBe('chmod 0640 -- /etc/app/config.yml');
    expect(cmd.symbolic).toBe('chmod u=rw,g=r,o= -- /etc/app/config.yml');
    expect(cmd.verify).toBe('stat -c \'%a %A %U:%G %n\' -- /etc/app/config.yml');
  });
  it('ajoute -R pour un traitement récursif', () => {
    expect(value(chmodCommands(0o750, './projet/', true)).octal).toBe('chmod -R 0750 -- ./projet/');
  });
  it.each([
    'fichier; rm -rf ~', '$(id)', '`id`', 'mon fichier', 'a|b', 'a&b', '-R', 'é.txt', "it's", '', 'a\nb',
  ])('refuse le chemin %j au lieu de le nettoyer', (path) => {
    expect(validatePath(path).ok).toBe(false);
  });
  it.each(['~/.ssh/id_ed25519', '/var/www/html', 'script.sh', './a/b-c_d.e'])('accepte %s', (path) => {
    expect(validatePath(path).ok).toBe(true);
  });
});

describe('umask', () => {
  it.each([
    ['0022', 0o644, 0o755],
    ['0027', 0o640, 0o750],
    ['0077', 0o600, 0o700],
    ['0002', 0o664, 0o775],
    ['0000', 0o666, 0o777],
  ])('umask %s donne fichiers %o et répertoires %o', (input, file, dir) => {
    const result = applyUmask(value(parseUmask(input)));
    expect(result.file).toBe(file);
    expect(result.directory).toBe(dir);
  });
  it('signale quand la soustraction « 666 − umask » est fausse', () => {
    const r = applyUmask(0o033);
    expect(r.file).toBe(0o644);
    expect(r.naiveFile).toBe(0o633);
    expect(applyUmask(0o022).naiveFile).toBeNull();
  });
  it('refuse un umask avec bits spéciaux', () => {
    expect(parseUmask('4022').ok).toBe(false);
  });
  it('évalue la sévérité', () => {
    expect(analyzeUmask(0o000)[0]?.severity).toBe('danger');
    expect(analyzeUmask(0o027)[0]?.severity).toBe('ok');
    expect(analyzeUmask(0o077)[0]?.severity).toBe('ok');
    expect(analyzeUmask(0o022)[0]?.severity).toBe('info');
  });
});

describe('chmod : constats de sécurité', () => {
  const severities = (mode: number) => analyzeMode(mode).map((f) => f.severity);
  it('777 est critique', () => expect(severities(0o777)).toContain('danger'));
  it('o+w sans sticky est critique', () => expect(severities(0o646)).toContain('danger'));
  it('reconnaît le sticky bit utile sur un répertoire d\'équipe (3770)', () => {
    const titles = analyzeMode(0o3770).map((f) => f.title);
    expect(titles).toContain('Répertoire d\'équipe protégé par le sticky bit');
    expect(titles.some((t) => t.startsWith('Sticky bit sans écriture'))).toBe(false);
  });
  it('signale le sticky bit inutile sans écriture partagée (1755)', () => {
    expect(analyzeMode(0o1755).map((f) => f.title)).toContain('Sticky bit sans écriture pour le groupe ni les autres');
  });
  it('1777 (/tmp) est conforme', () => {
    expect(severities(0o1777)).not.toContain('danger');
    expect(severities(0o1777)).toContain('ok');
  });
  it('SUID exécutable est critique, SUID sans x est une erreur probable', () => {
    expect(analyzeMode(0o4755).find((f) => f.title.startsWith('SUID'))?.severity).toBe('danger');
    expect(analyzeMode(0o4644).find((f) => f.title.startsWith('SUID'))?.severity).toBe('warning');
  });
  it('600 est signalé comme adapté aux secrets', () => {
    expect(analyzeMode(0o600).some((f) => f.severity === 'ok')).toBe(true);
  });
  it('détecte un propriétaire moins privilégié que les autres', () => {
    expect(analyzeMode(0o477).some((f) => f.title.includes('moins de droits'))).toBe(true);
  });
});
