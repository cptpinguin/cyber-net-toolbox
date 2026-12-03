import {
  checkbox, copyButton, field, findingList, messageList, readSelect, replaceContent, selectInput, textInput,
  type SelectOption,
} from '../../lib/components';
import { h } from '../../lib/dom';
import type { Severity } from '../../lib/findings';
import {
  KEY_BITS, KEY_FORMATS, PASSPHRASE_WORDS, PASSWORD_LENGTH, SEPARATORS, STRENGTH_LABEL, STRENGTH_THRESHOLDS, SYMBOLS,
  analyzePassword, generateKey, generatePassphrase, generatePassword, inspectUuid, strengthOf, uuidV4,
  type GeneratedSecret, type KeyBits, type KeyFormat, type Separator, type StrengthLevel,
} from './secrets';
import { WORDLIST } from './wordlist';

type SecretKind = 'password' | 'passphrase' | 'key' | 'uuid';
const KINDS: readonly SecretKind[] = ['password', 'passphrase', 'key', 'uuid'];
const KIND_OPTIONS: readonly SelectOption<SecretKind>[] = [
  { value: 'password', label: 'Mot de passe' },
  { value: 'passphrase', label: 'Phrase de passe' },
  { value: 'key', label: 'Clé technique (aléa brut)' },
  { value: 'uuid', label: 'UUID v4' },
];
const SEPARATOR_OPTIONS: readonly SelectOption<Separator>[] = [
  { value: '-', label: 'Tiret (-)' },
  { value: ' ', label: 'Espace' },
  { value: '.', label: 'Point (.)' },
  { value: '_', label: 'Tiret bas (_)' },
];
const BITS_OPTIONS: readonly SelectOption<string>[] = KEY_BITS.map((b) => ({ value: String(b), label: `${b} bits (${b / 8} octets)` }));
const BITS_VALUES = KEY_BITS.map(String);
const FORMAT_OPTIONS: readonly SelectOption<KeyFormat>[] = [
  { value: 'hex', label: 'Hexadécimal' },
  { value: 'base64', label: 'Base64' },
  { value: 'base64url', label: 'Base64URL (sans + / =)' },
];

const LEVEL_SEVERITY: Readonly<Record<StrengthLevel, Severity>> = {
  'tres-faible': 'danger', faible: 'warning', moyen: 'info', fort: 'ok',
};
const NUMBER = new Intl.NumberFormat('fr-FR', { maximumFractionDigits: 1 });

function strengthBadge(bits: number, level: StrengthLevel = strengthOf(bits)): HTMLElement {
  return h('span', { attrs: { class: `badge badge-lg badge-${LEVEL_SEVERITY[level]}` } }, `${STRENGTH_LABEL[level]} : ${NUMBER.format(bits)} bits`);
}

function numberInput(id: string, value: number, min: number, max: number): HTMLInputElement {
  const input = textInput({ id, value: String(value), describedBy: `${id}-hint` });
  input.type = 'number';
  input.min = String(min);
  input.max = String(max);
  return input;
}

function mountGenerator(): HTMLElement {
  const kind = selectInput('sec-kind', KIND_OPTIONS, 'password');

  // Mot de passe
  const length = numberInput('sec-length', PASSWORD_LENGTH.default, PASSWORD_LENGTH.min, PASSWORD_LENGTH.max);
  const lower = checkbox('sec-lower', 'Minuscules (a-z)', true);
  const upper = checkbox('sec-upper', 'Majuscules (A-Z)', true);
  const digits = checkbox('sec-digits', 'Chiffres (0-9)', true);
  const symbols = checkbox('sec-symbols', 'Symboles', true, `Parmi ${SYMBOLS} : ni apostrophe, ni guillemet, ni barre oblique inverse, ni espace, pour coller le secret sans échappement.`);
  const ambiguous = checkbox('sec-ambiguous', 'Exclure les caractères ambigus', false, 'Retire l, 1, I, |, O, 0, o, S, 5, B, 8, Z, 2 : utile pour un secret à recopier à la main.');
  const passwordOptions = h('div', { attrs: { class: 'form-grid' } },
    field('sec-length', 'Longueur', length, `De ${PASSWORD_LENGTH.min} à ${PASSWORD_LENGTH.max} caractères.`),
    lower.element, upper.element, digits.element, symbols.element, ambiguous.element,
  );

  // Phrase de passe
  const words = numberInput('sec-words', PASSPHRASE_WORDS.default, PASSPHRASE_WORDS.min, PASSPHRASE_WORDS.max);
  const separator = selectInput('sec-separator', SEPARATOR_OPTIONS, '-');
  const capitalize = checkbox('sec-capitalize', 'Majuscule initiale', false, 'Pour les politiques qui exigent une majuscule ; n\'ajoute pas d\'entropie.');
  const digit = checkbox('sec-digit', 'Ajouter un chiffre', false, 'Un chiffre aléatoire accolé à un mot tiré au hasard.');
  const passphraseOptions = h('div', { attrs: { class: 'form-grid' } },
    field('sec-words', 'Nombre de mots', words, `De ${PASSPHRASE_WORDS.min} à ${PASSPHRASE_WORDS.max} mots, tirés parmi ${WORDLIST.length} mots français courts.`),
    field('sec-separator', 'Séparateur', separator),
    capitalize.element, digit.element,
  );

  // Clé technique
  const bits = selectInput('sec-bits', BITS_OPTIONS, '256');
  const format = selectInput('sec-format', FORMAT_OPTIONS, 'base64url');
  const keyOptions = h('div', { attrs: { class: 'form-grid' } },
    field('sec-bits', 'Taille', bits, '256 bits conviennent à une clé de session, un jeton d\'API ou un secret HMAC.'),
    field('sec-format', 'Encodage', format, 'Base64URL se place sans échappement dans une URL ou un fichier .env.'),
  );

  const panels: Readonly<Record<SecretKind, HTMLElement | null>> = {
    password: passwordOptions, passphrase: passphraseOptions, key: keyOptions, uuid: null,
  };

  const generate = h('button', { attrs: { type: 'button', class: 'btn btn-primary' } }, 'Générer');
  const output = h('output', { attrs: { id: 'sec-output', class: 'mono sec-output', for: 'sec-kind' } });
  let current = '';
  const verdict = h('div', { attrs: { class: 'sec-verdict', 'aria-live': 'polite' } });
  const messages = h('div', { attrs: { 'aria-live': 'polite' } });
  const result = h('div', { attrs: { class: 'sec-result' } },
    h('div', { attrs: { class: 'sec-row' } }, output, copyButton(() => current, 'Copier', 'Copier le secret généré')),
    verdict,
  );

  const run = (): void => {
    const selected = readSelect(kind, KINDS, 'password');
    for (const [k, panel] of Object.entries(panels)) if (panel) panel.hidden = k !== selected;
    let secret: { ok: true; value: GeneratedSecret } | { ok: false; error: string };
    switch (selected) {
      case 'password':
        secret = generatePassword({
          length: Number(length.value),
          lower: lower.input.checked,
          upper: upper.input.checked,
          digits: digits.input.checked,
          symbols: symbols.input.checked,
          excludeAmbiguous: ambiguous.input.checked,
        });
        break;
      case 'passphrase':
        secret = generatePassphrase({
          words: Number(words.value),
          separator: readSelect(separator, SEPARATORS, '-'),
          capitalize: capitalize.input.checked,
          digit: digit.input.checked,
        });
        break;
      case 'key':
        secret = { ok: true, value: generateKey(Number(readSelect(bits, BITS_VALUES, '256')) as KeyBits, readSelect(format, KEY_FORMATS, 'base64url')) };
        break;
      case 'uuid':
        secret = { ok: true, value: uuidV4() };
        break;
    }
    if (!secret.ok) {
      result.hidden = true;
      current = '';
      replaceContent(messages, messageList('error', [secret.error]));
      return;
    }
    result.hidden = false;
    replaceContent(messages);
    current = secret.value.value;
    output.textContent = current;
    replaceContent(verdict,
      selected === 'uuid'
        ? h('span', { attrs: { class: 'badge badge-lg badge-info' } }, `${secret.value.bits} bits aléatoires`)
        : strengthBadge(secret.value.bits),
      h('p', { attrs: { class: 'field-hint' } }, secret.value.formula),
      selected === 'uuid'
        ? h('p', { attrs: { class: 'field-hint' } }, 'Un UUID est un IDENTIFIANT unique, pas un secret : il apparaît dans les URL et les journaux. Pour un jeton, préférez une clé technique de 256 bits.')
        : null,
    );
  };

  generate.addEventListener('click', run);
  const options = h('div', { attrs: { class: 'sec-options' } }, passwordOptions, passphraseOptions, keyOptions);
  options.addEventListener('input', run);
  options.addEventListener('change', run);
  kind.addEventListener('change', run);
  run();

  return h('section', { attrs: { class: 'section section-first' } },
    h('h2', { attrs: { class: 'section-title' } }, 'Générateur'),
    h('div', { attrs: { class: 'sec-kind-row' } }, field('sec-kind', 'Type de secret', kind), generate),
    options,
    messages,
    result,
    h('p', { attrs: { class: 'muted small' } },
      'Aléa : crypto.getRandomValues, le générateur cryptographique du navigateur, avec rejet du biais modulo. Le secret n\'est ni stocké, ni placé dans l\'URL, ni envoyé : il disparaît au rechargement de la page.'),
  );
}

function mountAnalyzer(): HTMLElement {
  const input = textInput({ id: 'sec-analyze', placeholder: 'Saisissez un mot de passe à évaluer', describedBy: 'sec-analyze-hint' });
  input.type = 'password';
  const reveal = checkbox('sec-reveal', 'Afficher', false);
  const results = h('div', { attrs: { 'aria-live': 'polite' } });

  const update = (): void => {
    const a = analyzePassword(input.value);
    if (a.length === 0) {
      replaceContent(results);
      return;
    }
    replaceContent(results,
      h('table', { attrs: { class: 'result-table' } },
        h('caption', { attrs: { class: 'visually-hidden' } }, 'Analyse du mot de passe saisi'),
        h('tbody', null,
          h('tr', null, h('th', { attrs: { scope: 'row' } }, 'Longueur'), h('td', null, `${a.length} caractères`)),
          h('tr', null, h('th', { attrs: { scope: 'row' } }, 'Types de caractères'), h('td', null, a.classes.join(', '))),
          h('tr', null, h('th', { attrs: { scope: 'row' } }, 'Taille de l\'alphabet'), h('td', null, `${a.pool} symboles possibles par caractère`)),
          h('tr', null, h('th', { attrs: { scope: 'row' } }, 'Entropie maximale'), h('td', null, `${a.length} × log2(${a.pool}) ≈ ${NUMBER.format(a.bits)} bits`)),
          h('tr', null, h('th', { attrs: { scope: 'row' } }, 'Verdict'), h('td', null, strengthBadge(a.bits, a.level))),
        ),
      ),
      findingList(a.findings),
    );
  };
  input.addEventListener('input', update);
  reveal.input.addEventListener('change', () => {
    input.type = reveal.input.checked ? 'text' : 'password';
  });

  return h('section', { attrs: { class: 'section' } },
    h('h2', { attrs: { class: 'section-title' } }, 'Analyser un mot de passe'),
    h('div', { attrs: { class: 'callout callout-warning', role: 'note' } },
      h('p', { attrs: { class: 'callout-text' } }, 'N\'évaluez jamais ici un mot de passe réellement en service, ni un secret de votre entreprise : testez plutôt un mot de passe du même modèle. L\'analyse est locale, mais un secret saisi ailleurs que dans son coffre-fort est un secret exposé.'),
    ),
    h('div', { attrs: { class: 'form-grid' } },
      field('sec-analyze', 'Mot de passe à évaluer', input, `Repères : ${STRENGTH_THRESHOLDS.faible} bits (faible), ${STRENGTH_THRESHOLDS.moyen} (moyen), ${STRENGTH_THRESHOLDS.fort} (fort).`),
      reveal.element,
    ),
    results,
  );
}

function mountUuidInspector(): HTMLElement {
  const input = textInput({ id: 'sec-uuid', placeholder: '123e4567-e89b-42d3-a456-426614174000', describedBy: 'sec-uuid-hint' });
  const results = h('div', { attrs: { 'aria-live': 'polite' } });
  const VARIANT: Readonly<Record<string, string>> = {
    ncs: 'NCS (historique)', rfc: 'RFC 9562 (standard)', microsoft: 'Microsoft (historique)', future: 'Réservée',
  };
  const update = (): void => {
    if (input.value.trim() === '') {
      replaceContent(results);
      return;
    }
    const r = inspectUuid(input.value);
    if (!r.ok) {
      input.setAttribute('aria-invalid', 'true');
      replaceContent(results, messageList('error', [r.error]));
      return;
    }
    input.removeAttribute('aria-invalid');
    const u = r.value;
    const date = u.timestampMs === null ? null : new Date(u.timestampMs);
    replaceContent(results, h('table', { attrs: { class: 'result-table' } },
      h('caption', { attrs: { class: 'visually-hidden' } }, 'Structure de l\'UUID'),
      h('tbody', null,
        h('tr', null, h('th', { attrs: { scope: 'row' } }, 'Forme normalisée'), h('td', { attrs: { class: 'mono' } }, u.normalized)),
        h('tr', null, h('th', { attrs: { scope: 'row' } }, 'Version'), h('td', null,
          u.special === 'nil' ? 'UUID nul (tout à zéro)' : u.special === 'max' ? 'UUID max (tout à un)' : String(u.version))),
        h('tr', null, h('th', { attrs: { scope: 'row' } }, 'Variante'), h('td', null, VARIANT[u.variant] ?? u.variant)),
        date === null || Number.isNaN(date.getTime()) ? null : h('tr', null,
          h('th', { attrs: { scope: 'row' } }, 'Date de création'),
          h('td', null, `${date.toISOString()} : un UUID v1, v6 ou v7 révèle quand il a été créé (et, en v1, la machine).`)),
      ),
    ));
  };
  input.addEventListener('input', update);
  return h('section', { attrs: { class: 'section' } },
    h('h2', { attrs: { class: 'section-title' } }, 'Inspecter un UUID'),
    h('div', { attrs: { class: 'form-grid form-grid-single' } },
      field('sec-uuid', 'UUID', input, 'Accepte majuscules, accolades et préfixe urn:uuid:.'),
    ),
    results,
  );
}

export function mountSecrets(container: HTMLElement): void {
  container.append(mountGenerator(), mountAnalyzer(), mountUuidInspector());
}
