import { describe, expect, it } from 'vitest';
import {
  generateHardening, generateKeyCommands, parseUserList, validateComment, validateHost, validateKeyFile, validatePort,
  validateUser, type HardeningInput, type KeyInput,
} from './ssh';

const KEY: KeyInput = {
  type: 'ed25519', comment: 'admin@poste-01', rounds: 100, fileName: 'id_ed25519', user: 'admin', host: '192.0.2.10', port: '22',
};
const HARD: HardeningInput = {
  fileName: '00-hardening.conf', port: '22', allowUsers: 'admin deploy', maxAuthTries: 3, disableForwarding: true, loginUser: 'admin',
};

const keys = (over: Partial<KeyInput>) => {
  const r = generateKeyCommands({ ...KEY, ...over });
  if (!r.ok) throw new Error(r.error);
  return r.value;
};
const hard = (over: Partial<HardeningInput>) => {
  const r = generateHardening({ ...HARD, ...over });
  if (!r.ok) throw new Error(r.error);
  return r.value;
};

describe('ssh : validation', () => {
  it.each(['admin', '_svc', 'deploy-01', 'a'])('accepte le compte %s', (u) => expect(validateUser(u).ok).toBe(true));
  it.each(['Admin', '1abc', 'ad min', 'root;id', '$(id)', 'a'.repeat(33), ''])('refuse le compte %j', (u) => expect(validateUser(u).ok).toBe(false));
  it('lit une liste de comptes sans doublon', () => {
    expect(parseUserList('admin, deploy  admin')).toEqual({ ok: true, value: ['admin', 'deploy'] });
    expect(parseUserList('admin bad;user').ok).toBe(false);
  });
  it.each(['192.0.2.10', 'bastion.example.com', 'srv-01'])('accepte le serveur %s', (h) => expect(validateHost(h).ok).toBe(true));
  it.each(['192.0.2.300', 'a b', 'host;reboot', '-oProxyCommand=x', '.example.com', ''])('refuse le serveur %j', (h) => expect(validateHost(h).ok).toBe(false));
  it.each(['0', '65536', '22a', '-1'])('refuse le port %j', (p) => expect(validatePort(p).ok).toBe(false));
  it.each(["a'b", 'a"b', 'a$b', 'é'])('refuse le commentaire %j', (c) => expect(validateComment(c).ok).toBe(false));
  it.each(['../id', 'id.pub', '.hidden', 'a/b'])('refuse le fichier de clé %j', (f) => expect(validateKeyFile(f).ok).toBe(false));
});

describe('ssh : clés', () => {
  it('génère une clé Ed25519 avec 100 tours de KDF par défaut', () => {
    expect(keys({}).keygen).toBe('ssh-keygen -t ed25519 -a 100 -C \'admin@poste-01\' -f ~/.ssh/id_ed25519');
  });
  it('fixe la taille pour RSA (4096) et ECDSA (521) et avertit', () => {
    const rsa = keys({ type: 'rsa', fileName: 'id_rsa' });
    expect(rsa.keygen).toContain('-t rsa -b 4096');
    expect(rsa.warnings.length).toBeGreaterThan(0);
    expect(keys({ type: 'ecdsa' }).keygen).toContain('-t ecdsa -b 521');
  });
  it('installe la clé publique, sous Linux et sous Windows', () => {
    const c = keys({ port: '2222' });
    expect(c.copyLinux).toBe('ssh-copy-id -i ~/.ssh/id_ed25519.pub -p 2222 admin@192.0.2.10');
    expect(c.copyWindows).toContain('type $env:USERPROFILE\\.ssh\\id_ed25519.pub | ssh -p 2222 admin@192.0.2.10');
    expect(c.copyWindows).toContain('umask 077');
  });
  it('impose 700 sur ~/.ssh et 600 sur la clé privée', () => {
    expect(keys({}).permissionsClient.split('\n')).toEqual(['chmod 700 ~/.ssh', 'chmod 600 ~/.ssh/id_ed25519', 'chmod 644 ~/.ssh/id_ed25519.pub']);
  });
  it('omet -C quand le commentaire est vide et refuse des tours hors bornes', () => {
    expect(keys({ comment: '' }).keygen).not.toContain('-C');
    expect(generateKeyCommands({ ...KEY, rounds: 5 }).ok).toBe(false);
    expect(generateKeyCommands({ ...KEY, rounds: 1000 }).ok).toBe(false);
  });
});

describe('ssh : durcissement de sshd', () => {
  it('contient les directives de base recommandées', () => {
    const lines = hard({}).config.split('\n');
    for (const directive of [
      'Port 22', 'PermitRootLogin no', 'PasswordAuthentication no', 'KbdInteractiveAuthentication no', 'MaxAuthTries 3',
      'AllowUsers admin deploy', 'AuthenticationMethods publickey', 'LogLevel VERBOSE', 'DisableForwarding yes',
    ]) expect(lines, directive).toContain(directive);
  });
  it('n\'écrit qu\'une valeur par mot-clé (la première l\'emporte)', () => {
    const keywords = hard({}).config.split('\n').filter((l) => /^[A-Z]/.test(l)).map((l) => l.split(' ')[0]);
    expect(new Set(keywords).size).toBe(keywords.length);
  });
  it('teste la syntaxe avant de recharger', () => {
    const apply = hard({}).apply.split('\n');
    expect(apply.indexOf('sudo sshd -t')).toBeLessThan(apply.findIndex((l) => l.includes('reload')));
    expect(hard({}).path).toBe('/etc/ssh/sshd_config.d/00-hardening.conf');
  });
  it('alerte sur 99-hardening.conf, lu en dernier', () => {
    const f = hard({ fileName: '99-hardening.conf' }).findings;
    expect(f.find((x) => x.title.includes('99-hardening'))?.severity).toBe('danger');
    expect(hard({}).findings.find((x) => x.title.includes('00-hardening'))?.severity).toBe('ok');
  });
  it('détecte un verrouillage du compte de connexion', () => {
    expect(hard({ loginUser: 'alice' }).findings.some((f) => f.severity === 'danger' && f.title.includes('alice'))).toBe(true);
  });
  it('détaille les étapes d\'un changement de port', () => {
    const out = hard({ port: '2222' });
    expect(out.findings.some((f) => f.detail?.includes('semanage port -a -t ssh_port_t -p tcp 2222'))).toBe(true);
    expect(out.apply).toContain('daemon-reload');
  });
  it('signale AllowUsers vide et refuse des valeurs invalides', () => {
    expect(hard({ allowUsers: '' }).findings.some((f) => f.title === 'AllowUsers vide')).toBe(true);
    expect(generateHardening({ ...HARD, allowUsers: 'admin; rm' }).ok).toBe(false);
    expect(generateHardening({ ...HARD, maxAuthTries: 10 }).ok).toBe(false);
  });
});
