import { describe, expect, it } from 'vitest';
import {
  NFT_BASELINE, UFW_BASELINE, generateRules, parsePorts, validateComment, type FirewallInput,
} from './firewall';

const base: FirewallInput = { action: 'allow', protocol: 'tcp', ports: '22', source: '', comment: '' };
const gen = (over: Partial<FirewallInput>) => generateRules({ ...base, ...over });
const okOut = (over: Partial<FirewallInput>) => {
  const r = gen(over);
  if (!r.ok) throw new Error(r.error);
  return r.value;
};
const errorOf = (over: Partial<FirewallInput>) => {
  const r = gen(over);
  if (r.ok) throw new Error('erreur attendue');
  return r.error;
};

describe('parsePorts', () => {
  it.each([
    ['22', [{ from: 22, to: 22 }]],
    ['1', [{ from: 1, to: 1 }]],
    ['65535', [{ from: 65535, to: 65535 }]],
    ['8000-8100', [{ from: 8000, to: 8100 }]],
    ['8000:8100', [{ from: 8000, to: 8100 }]],
    ['443, 80', [{ from: 80, to: 80 }, { from: 443, to: 443 }]],
    ['', []],
  ])('%j', (text, expected) => expect(parsePorts(text)).toEqual({ ok: true, value: expected }));

  it.each(['0', '65536', '-1', '022', '22a', 'ssh', '100-50', '1-2-3', '80,,443', '80,', '1e3', '80 443'])(
    'rejette %j',
    (text) => expect(parsePorts(text).ok).toBe(false),
  );

  it.each(['80,80', '80-90,85', '1000-2000,2000-3000'])('rejette les chevauchements %j', (text) => {
    expect(parsePorts(text).ok).toBe(false);
  });
});

describe('validateComment : défense contre l\'injection shell', () => {
  it.each(['SSH admin', 'Accès VPN (site Lyon) #42', 'web-01/front', 'élève@labo', ''])('accepte %j', (c) => {
    expect(validateComment(c).ok).toBe(true);
  });
  it.each([
    "x'; rm -rf / #",
    'x"; reboot',
    '$(curl evil)',
    '`id`',
    'a && b',
    'a | b',
    'a; b',
    'a\\b',
    'ligne1\nligne2',
    'a > /etc/passwd',
    '${IFS}',
    '{ }',
    'a!b',
  ])('refuse %j', (c) => expect(validateComment(c).ok).toBe(false));

  it('refuse un commentaire de plus de 64 caractères', () => {
    expect(validateComment('a'.repeat(65)).ok).toBe(false);
    expect(validateComment('a'.repeat(64)).ok).toBe(true);
  });

  it('aucune sortie n\'est produite si le commentaire est dangereux', () => {
    expect(gen({ comment: "x'; rm -rf / #" }).ok).toBe(false);
  });
});

describe('generateRules : ufw', () => {
  it('autorisation simple', () => {
    expect(okOut({}).ufw).toEqual(['sudo ufw allow in proto tcp from any to any port 22']);
  });

  it('source, commentaire et refus', () => {
    expect(okOut({ action: 'deny', source: '203.0.113.7', ports: '3306', comment: 'Bloquer scanner' }).ufw).toEqual([
      "sudo ufw deny in proto tcp from 203.0.113.7 to any port 3306 comment 'Bloquer scanner'",
    ]);
  });

  it('reject', () => {
    expect(okOut({ action: 'reject', protocol: 'udp', ports: '161' }).ufw[0]).toMatch(/^sudo ufw reject in proto udp /);
  });

  it('plage : séparateur ":" côté ufw', () => {
    expect(okOut({ ports: '6000-6007' }).ufw).toEqual(['sudo ufw allow in proto tcp from any to any port 6000:6007']);
  });

  it('liste de ports', () => {
    expect(okOut({ ports: '443,80' }).ufw).toEqual(['sudo ufw allow in proto tcp from any to any port 80,443']);
  });

  it('tcp + udp sur un port unique : une seule règle sans proto', () => {
    expect(okOut({ protocol: 'tcp-udp', ports: '53' }).ufw).toEqual(['sudo ufw allow in from any to any port 53']);
  });

  it('tcp + udp sur une plage : deux règles (ufw exige proto)', () => {
    expect(okOut({ protocol: 'tcp-udp', ports: '60000-61000' }).ufw).toEqual([
      'sudo ufw allow in proto tcp from any to any port 60000:61000',
      'sudo ufw allow in proto udp from any to any port 60000:61000',
    ]);
  });

  it('protocole « tous » sans port : bloque une source entière', () => {
    expect(okOut({ action: 'deny', protocol: 'any', ports: '', source: '198.51.100.0/24' }).ufw).toEqual([
      'sudo ufw deny in from 198.51.100.0/24 to any',
    ]);
  });

  it('normalise une source dont les bits hôte sont à 1', () => {
    const out = okOut({ source: '192.168.1.77/24' });
    expect(out.ufw[0]).toContain('from 192.168.1.0/24 ');
    expect(out.warnings.join(' ')).toContain('normalisée');
  });

  it('limite multiport de ufw (15 emplacements, plage = 2)', () => {
    const fifteen = Array.from({ length: 15 }, (_, i) => 1000 + i).join(',');
    expect(gen({ ports: fifteen }).ok).toBe(true);
    expect(gen({ ports: `${fifteen},2000` }).ok).toBe(false);
    expect(gen({ ports: Array.from({ length: 8 }, (_, i) => `${i * 10 + 100}-${i * 10 + 105}`).join(',') }).ok).toBe(false);
  });
});

describe('generateRules : nftables', () => {
  it('règle simple', () => {
    const out = okOut({});
    expect(out.nftRules).toEqual(['tcp dport 22 accept']);
    expect(out.nftCommands).toEqual(["sudo nft 'add rule inet filter input tcp dport 22 accept'"]);
  });

  it('source, liste, commentaire et drop', () => {
    expect(okOut({ action: 'deny', source: '10.0.0.0/8', ports: '80,443', comment: 'web' }).nftRules).toEqual([
      'ip saddr 10.0.0.0/8 tcp dport { 80, 443 } drop comment "web"',
    ]);
  });

  it('plage : séparateur "-" côté nftables', () => {
    expect(okOut({ protocol: 'udp', ports: '6000:6007' }).nftRules).toEqual(['udp dport 6000-6007 accept']);
  });

  it('tcp + udp : une seule règle via th dport', () => {
    expect(okOut({ protocol: 'tcp-udp', ports: '53' }).nftRules).toEqual(['meta l4proto { tcp, udp } th dport 53 accept']);
  });

  it('protocole « tous » sans port', () => {
    expect(okOut({ action: 'reject', protocol: 'any', ports: '', source: '203.0.113.9' }).nftRules).toEqual([
      'ip saddr 203.0.113.9 reject',
    ]);
  });

  it('une source /32 est écrite sans suffixe', () => {
    expect(okOut({ source: '192.168.1.5/32' }).nftRules[0]).toBe('ip saddr 192.168.1.5 tcp dport 22 accept');
  });
});

describe('generateRules : validation et avertissements', () => {
  it('refuse une règle sans port ni source', () => {
    expect(errorOf({ ports: '', protocol: 'any' })).toMatch(/trop large/);
  });
  it('refuse un port avec le protocole « tous »', () => {
    expect(errorOf({ protocol: 'any' })).toMatch(/tcp/);
  });
  it('agrège plusieurs erreurs', () => {
    const e = errorOf({ ports: '99999', source: '300.1.1.1', comment: '$(id)' });
    expect(e.split('\n')).toHaveLength(3);
  });
  it('refuse une source IPv6', () => {
    expect(errorOf({ source: '2001:db8::1' })).toMatch(/IPv6/);
  });
  it('avertit quand SSH est ouvert à tous', () => {
    expect(okOut({}).warnings.join(' ')).toMatch(/SSH \(22\)/);
  });
  it('avertit quand une plage englobe un service sensible', () => {
    expect(okOut({ ports: '3300-3400' }).warnings.join(' ')).toMatch(/MySQL.*RDP/);
  });
  it('n\'avertit pas quand SSH est restreint à un réseau', () => {
    expect(okOut({ source: '192.168.10.0/24' }).warnings).toEqual([]);
  });
  it('avertit d\'un risque de perte d\'accès en bloquant SSH', () => {
    expect(okOut({ action: 'deny' }).warnings.join(' ')).toMatch(/perte de l'accès/);
  });
  it('rappelle l\'ordre des règles ufw pour un blocage ciblé', () => {
    expect(okOut({ action: 'deny', source: '203.0.113.1' }).warnings.join(' ')).toMatch(/insert 1/);
  });
});

describe('socles recommandés', () => {
  it('ufw : SSH autorisé AVANT l\'activation, politique deny incoming', () => {
    const lines = UFW_BASELINE.split('\n');
    const ssh = lines.findIndex((l) => l.includes('port 22'));
    const enable = lines.indexOf('sudo ufw enable');
    expect(lines).toContain('sudo ufw default deny incoming');
    expect(ssh).toBeGreaterThanOrEqual(0);
    expect(ssh).toBeLessThan(enable);
  });
  it('nftables : politique drop, états, loopback et ICMPv6', () => {
    expect(NFT_BASELINE).toContain('policy drop;');
    expect(NFT_BASELINE).toContain('ct state established,related accept');
    expect(NFT_BASELINE).toContain('iif "lo" accept');
    expect(NFT_BASELINE).toContain('ipv6-icmp');
    expect(NFT_BASELINE).not.toContain('limit rate');
  });
});
