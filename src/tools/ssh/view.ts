import {
  checkbox, codeBlock, field, findingList, messageList, readSelect, replaceContent, selectInput, textInput,
  type SelectOption,
} from '../../lib/components';
import { h } from '../../lib/dom';
import {
  DROP_IN_NAMES, KDF_DEFAULT, KDF_MAX, KDF_MIN, KEY_TYPES, MAX_AUTH_TRIES_RANGE, defaultKeyFile, generateHardening,
  generateKeyCommands, type DropInName, type KeyType,
} from './ssh';

const KEY_OPTIONS: readonly SelectOption<KeyType>[] = [
  { value: 'ed25519', label: 'Ed25519 (recommandé)' },
  { value: 'ecdsa', label: 'ECDSA P-521' },
  { value: 'rsa', label: 'RSA 4096 (compatibilité)' },
];
const DROP_IN_OPTIONS: readonly SelectOption<DropInName>[] = [
  { value: '00-hardening.conf', label: '00-hardening.conf (lu en premier : prioritaire)' },
  { value: '99-hardening.conf', label: '99-hardening.conf (lu en dernier : ignoré si déjà défini)' },
];
const TRIES_OPTIONS: readonly SelectOption<string>[] = Array.from(
  { length: MAX_AUTH_TRIES_RANGE.max - MAX_AUTH_TRIES_RANGE.min + 1 },
  (_, i) => ({ value: String(i + MAX_AUTH_TRIES_RANGE.min), label: String(i + MAX_AUTH_TRIES_RANGE.min) }),
);
const TRIES_VALUES = TRIES_OPTIONS.map((o) => o.value);

function mountKeys(): HTMLElement {
  const type = selectInput('ssh-type', KEY_OPTIONS, 'ed25519');
  const comment = textInput({ id: 'ssh-comment', value: 'admin@poste-01', placeholder: 'compte@poste', describedBy: 'ssh-comment-hint' });
  const rounds = textInput({ id: 'ssh-rounds', value: String(KDF_DEFAULT), describedBy: 'ssh-rounds-hint' });
  rounds.inputMode = 'numeric';
  const file = textInput({ id: 'ssh-file', value: defaultKeyFile('ed25519'), describedBy: 'ssh-file-hint' });
  const user = textInput({ id: 'ssh-user', value: 'admin', placeholder: 'admin', describedBy: 'ssh-user-hint' });
  const host = textInput({ id: 'ssh-host', value: '192.0.2.10', placeholder: '192.0.2.10 ou srv.example.com', describedBy: 'ssh-host-hint' });
  const port = textInput({ id: 'ssh-port', value: '22', describedBy: 'ssh-port-hint' });

  const keygen = codeBlock('1. Générer la paire de clés (poste client)');
  const copyLinux = codeBlock('2. Installer la clé publique : Linux / macOS (ssh-copy-id)');
  const copyWindows = codeBlock('2 bis. Installer la clé publique : Windows (PowerShell)');
  const permsClient = codeBlock('3. Permissions sur le poste client');
  const permsServer = codeBlock('4. Permissions sur le serveur');
  const test = codeBlock('5. Tester la connexion par clé uniquement');
  const messages = h('div', { attrs: { 'aria-live': 'polite' } });
  const outputs = h('div', { attrs: { class: 'outputs' } },
    keygen.element, copyLinux.element, copyWindows.element, permsClient.element, permsServer.element, test.element);

  let previousType: KeyType = 'ed25519';
  const update = (): void => {
    const current = readSelect(type, KEY_TYPES, 'ed25519');
    // Nom de fichier par défaut qui suit le type, sauf s'il a été personnalisé.
    if (current !== previousType && file.value === defaultKeyFile(previousType)) file.value = defaultKeyFile(current);
    previousType = current;
    const result = generateKeyCommands({
      type: current,
      comment: comment.value,
      rounds: Number(rounds.value),
      fileName: file.value,
      user: user.value,
      host: host.value,
      port: port.value,
    });
    if (!result.ok) {
      outputs.hidden = true;
      replaceContent(messages, messageList('error', result.error.split('\n')));
      return;
    }
    outputs.hidden = false;
    const c = result.value;
    keygen.set(c.keygen);
    copyLinux.set(c.copyLinux);
    copyWindows.set(c.copyWindows);
    permsClient.set(c.permissionsClient);
    permsServer.set(c.permissionsServer);
    test.set(c.test);
    replaceContent(messages, messageList('warning', c.warnings));
  };

  const form = h('div', { attrs: { class: 'form-grid' } },
    field('ssh-type', 'Type de clé', type, 'Ed25519 : clé courte, rapide, sans paramètre à choisir.'),
    field('ssh-comment', 'Commentaire (-C)', comment, 'Repère qui suit la clé publique dans authorized_keys (souvent compte@poste). Lettres non accentuées, chiffres, espace et @ . _ + - uniquement.'),
    field('ssh-rounds', 'Tours de dérivation (-a)', rounds, `De ${KDF_MIN} à ${KDF_MAX}. Plus il y en a, plus la phrase de passe résiste à la force brute si la clé privée est volée.`),
    field('ssh-file', 'Nom du fichier de clé', file, 'Créé dans ~/.ssh ; la clé publique reçoit l\'extension .pub.'),
    field('ssh-user', 'Compte sur le serveur', user, 'Compte Linux qui recevra la clé publique.'),
    field('ssh-host', 'Serveur', host, 'Adresse IPv4 ou nom d\'hôte.'),
    field('ssh-port', 'Port SSH', port, '22 par défaut.'),
  );
  form.addEventListener('input', update);
  form.addEventListener('change', update);
  update();

  return h('section', { attrs: { class: 'section section-first' } },
    h('h2', { attrs: { class: 'section-title' } }, 'Clé SSH (poste client)'),
    h('p', { attrs: { class: 'muted small' } }, 'ssh-keygen demande une phrase de passe : saisissez-en une (le générateur « Secrets / Entropie » en produit). Elle chiffre la clé privée sur le disque ; ssh-agent évite de la retaper.'),
    form,
    messages,
    outputs,
  );
}

function mountHardening(): HTMLElement {
  const fileName = selectInput('ssh-dropin', DROP_IN_OPTIONS, '00-hardening.conf');
  const port = textInput({ id: 'ssh-srv-port', value: '22', describedBy: 'ssh-srv-port-hint' });
  const allowUsers = textInput({ id: 'ssh-allow', value: 'admin', placeholder: 'admin deploy', describedBy: 'ssh-allow-hint' });
  const loginUser = textInput({ id: 'ssh-login', value: 'admin', placeholder: 'admin', describedBy: 'ssh-login-hint' });
  const tries = selectInput('ssh-tries', TRIES_OPTIONS, '3');
  const forwarding = checkbox('ssh-forwarding', 'Désactiver les redirections (DisableForwarding)', true, 'Interdit tunnels, X11 et redirection d\'agent. Décochez si vous utilisez ssh -L/-R ou un rebond (ProxyJump) via ce serveur.');

  const config = codeBlock('Fichier de durcissement');
  const apply = codeBlock('Appliquer sans se couper l\'accès');
  const verify = codeBlock('Vérifier la configuration effective');
  const messages = h('div', { attrs: { 'aria-live': 'polite' } });
  const analysis = h('div', { attrs: { 'aria-live': 'polite' } });
  const outputs = h('div', { attrs: { class: 'outputs' } }, config.element, apply.element, verify.element);

  const update = (): void => {
    const result = generateHardening({
      fileName: readSelect(fileName, DROP_IN_NAMES, '00-hardening.conf'),
      port: port.value,
      allowUsers: allowUsers.value,
      maxAuthTries: Number(readSelect(tries, TRIES_VALUES, '3')),
      disableForwarding: forwarding.input.checked,
      loginUser: loginUser.value,
    });
    if (!result.ok) {
      outputs.hidden = true;
      replaceContent(analysis);
      replaceContent(messages, messageList('error', result.error.split('\n')));
      return;
    }
    outputs.hidden = false;
    replaceContent(messages);
    config.set(`# ${result.value.path}\n${result.value.config}`);
    apply.set(result.value.apply);
    verify.set(result.value.verify);
    replaceContent(analysis, findingList(result.value.findings));
  };

  const form = h('div', { attrs: { class: 'form-grid' } },
    field('ssh-dropin', 'Fichier de configuration', fileName, 'Fichier déposé dans /etc/ssh/sshd_config.d/ : pour sshd, la PREMIÈRE valeur lue l\'emporte.'),
    field('ssh-srv-port', 'Port d\'écoute', port, 'Changer de port réduit le bruit des robots, sans remplacer l\'authentification par clé.'),
    field('ssh-allow', 'Comptes autorisés (AllowUsers)', allowUsers, 'Liste séparée par des espaces : tout autre compte est refusé, même avec une clé valide.'),
    field('ssh-login', 'Compte avec lequel vous vous connectez', loginUser, 'Sert uniquement à vérifier que vous ne vous excluez pas vous-même.'),
    field('ssh-tries', 'Essais par connexion (MaxAuthTries)', tries, 'Au-delà, la connexion est coupée. Chaque clé chargée dans ssh-agent compte pour un essai.'),
    forwarding.element,
  );
  form.addEventListener('input', update);
  form.addEventListener('change', update);
  update();

  return h('section', { attrs: { class: 'section' } },
    h('h2', { attrs: { class: 'section-title' } }, 'Durcissement du serveur (sshd)'),
    h('div', { attrs: { class: 'callout callout-warning', role: 'note' } },
      h('p', { attrs: { class: 'callout-title' } }, 'Avant de recharger sshd'),
      h('p', { attrs: { class: 'callout-text' } }, 'Vérifiez que la connexion par clé fonctionne, gardez une session ouverte pendant toute la manipulation et testez depuis un second terminal. sshd -t valide la syntaxe : un fichier invalide empêche le service de redémarrer.'),
    ),
    form,
    messages,
    outputs,
    h('h3', { attrs: { class: 'section-title' } }, 'Analyse'),
    analysis,
  );
}

export function mountSsh(container: HTMLElement): void {
  container.append(mountKeys(), mountHardening());
}
