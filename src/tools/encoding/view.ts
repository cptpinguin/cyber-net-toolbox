import {
  codeBlock, field, messageList, readSelect, replaceContent, selectInput, textArea, textInput, type SelectOption,
} from '../../lib/components';
import { utf8Encode } from '../../lib/bytes';
import { h } from '../../lib/dom';
import {
  ENCODING_FORMATS, HASH_ALGORITHMS, MAX_FILE_BYTES, decodeText, digestAll, encodeText, matchDigest, type EncodingFormat,
} from './encoding';

type Mode = 'encode' | 'decode';
const MODES: readonly Mode[] = ['encode', 'decode'];

const MODE_OPTIONS: readonly SelectOption<Mode>[] = [
  { value: 'encode', label: 'Encoder le texte' },
  { value: 'decode', label: 'Décoder l\'entrée' },
];

const FORMAT_LABEL: Readonly<Record<EncodingFormat, string>> = {
  base64: 'Base64',
  base64url: 'Base64URL',
  url: 'Encodage URL (percent-encoding)',
  hex: 'Hexadécimal',
};
const FORMAT_OPTIONS: readonly SelectOption<EncodingFormat>[] = ENCODING_FORMATS.map((f) => ({ value: f, label: FORMAT_LABEL[f] }));

const SIZE = new Intl.NumberFormat('fr-FR');

function mountCodec(): { element: HTMLElement; input: HTMLTextAreaElement } {
  const input = textArea({ id: 'enc-input', rows: 4, value: 'Cyber-Net Toolbox : 192.168.1.0/24 & ✓' });
  const mode = selectInput('enc-mode', MODE_OPTIONS, 'encode');
  const format = selectInput('enc-format', FORMAT_OPTIONS, 'base64');
  const formatField = field('enc-format', 'Format de l\'entrée', format);
  const output = h('div', { attrs: { class: 'outputs', 'aria-live': 'polite' } });
  const blocks = new Map(ENCODING_FORMATS.map((f) => [f, codeBlock(FORMAT_LABEL[f])]));
  const decodedBlock = codeBlock('Résultat décodé');

  const update = (): void => {
    const current = readSelect(mode, MODES, 'encode');
    formatField.hidden = current === 'encode';
    if (current === 'encode') {
      const errors: string[] = [];
      for (const [f, block] of blocks) {
        const r = encodeText(input.value, f);
        if (r.ok) block.set(r.value);
        else errors.push(r.error);
      }
      replaceContent(output, messageList('error', errors), [...blocks.values()].map((b) => b.element));
      return;
    }
    const r = decodeText(input.value, readSelect(format, ENCODING_FORMATS, 'base64'));
    if (!r.ok) {
      replaceContent(output, messageList('error', [r.error]));
      return;
    }
    decodedBlock.set(r.value.text ?? r.value.hex);
    replaceContent(output,
      r.value.text === null
        ? messageList('info', [`Contenu binaire (${r.value.byteLength} octets, UTF-8 invalide) : affichage en hexadécimal.`])
        : null,
      decodedBlock.element,
    );
  };

  const form = h('div', { attrs: { class: 'form-grid' } },
    field('enc-mode', 'Opération', mode),
    formatField,
  );
  form.addEventListener('input', update);
  input.addEventListener('input', update);
  update();

  return {
    input,
    element: h('section', { attrs: { class: 'section section-first' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Encodage et décodage'),
      h('p', { attrs: { class: 'muted small' } }, 'Un encodage n\'est pas un chiffrement : Base64 ne protège aucune donnée.'),
      h('div', { attrs: { class: 'form-grid form-grid-wide' } }, field('enc-input', 'Entrée', input)),
      form,
      output,
    ),
  };
}

function mountTextHash(source: HTMLTextAreaElement): HTMLElement {
  const blocks = new Map(HASH_ALGORITHMS.map((alg) => [alg, codeBlock(alg)]));
  let sequence = 0;

  const update = (): void => {
    // Hachage asynchrone : une réponse lente ne doit pas écraser un résultat plus récent.
    const current = ++sequence;
    void digestAll(utf8Encode(source.value)).then((digests) => {
      if (current !== sequence) return;
      for (const [alg, block] of blocks) block.set(digests[alg]);
    });
  };
  source.addEventListener('input', update);
  update();

  return h('section', { attrs: { class: 'section' } },
    h('h2', { attrs: { class: 'section-title' } }, 'Empreintes du texte (UTF-8)'),
    h('p', { attrs: { class: 'muted small' } },
      'Calculées par crypto.subtle.digest() sur les octets UTF-8 exacts de l\'entrée, sans retour à la ligne final. Équivalent shell : ',
      h('code', null, 'printf \'%s\' "texte" | sha256sum'),
      ' (et non ', h('code', null, 'echo'), ', qui ajoute « \\n »).',
    ),
    h('div', { attrs: { class: 'outputs' } }, [...blocks.values()].map((b) => b.element)),
  );
}

function mountFileHash(): HTMLElement {
  const file = h('input', { attrs: { type: 'file', id: 'enc-file', class: 'input' } });
  const expected = textInput({ id: 'enc-expected', placeholder: 'empreinte publiée (sortie de sha256sum acceptée)', describedBy: 'enc-expected-hint' });
  const result = h('div', { attrs: { class: 'outputs', 'aria-live': 'polite' } });
  const blocks = new Map(HASH_ALGORITHMS.map((alg) => [alg, codeBlock(alg)]));
  let digests: Record<(typeof HASH_ALGORITHMS)[number], string> | null = null;
  let label = '';
  let sequence = 0;

  const render = (): void => {
    if (digests === null) return;
    const match = matchDigest(expected.value, digests);
    let verdict: HTMLElement | null = null;
    if (match === 'invalid') verdict = messageList('error', ['L\'empreinte attendue doit être hexadécimale.']);
    else if (match !== null) verdict = h('p', { attrs: { class: 'verdict verdict-ok', role: 'status' } }, `Correspondance ${match} : le fichier est identique à celui publié.`);
    else if (expected.value.trim() !== '') verdict = h('p', { attrs: { class: 'verdict verdict-danger', role: 'alert' } }, 'Aucune correspondance : fichier corrompu, modifié, ou empreinte d\'un autre fichier.');
    replaceContent(result, h('p', { attrs: { class: 'muted small' } }, label), verdict, [...blocks.values()].map((b) => b.element));
  };

  file.addEventListener('change', () => {
    const selected = file.files?.[0];
    const current = ++sequence;
    digests = null;
    if (!selected) {
      replaceContent(result);
      return;
    }
    if (selected.size > MAX_FILE_BYTES) {
      replaceContent(result, messageList('error', [`Fichier trop volumineux (${SIZE.format(selected.size)} octets) : limite de ${SIZE.format(MAX_FILE_BYTES)} octets, car l'API Web Crypto charge tout le fichier en mémoire. Utilisez sha256sum.`]));
      return;
    }
    replaceContent(result, h('p', { attrs: { class: 'muted small' } }, `Calcul en cours pour ${selected.name}…`));
    // Lecture locale via l'API File : aucun envoi réseau.
    void selected.arrayBuffer().then(digestAll).then((values) => {
      if (current !== sequence) return;
      digests = values;
      label = `${selected.name} · ${SIZE.format(selected.size)} octets`;
      for (const [alg, block] of blocks) block.set(values[alg]);
      render();
    }, () => {
      if (current === sequence) replaceContent(result, messageList('error', ['Lecture du fichier impossible.']));
    });
  });
  expected.addEventListener('input', render);

  return h('section', { attrs: { class: 'section' } },
    h('h2', { attrs: { class: 'section-title' } }, 'Vérifier un fichier téléchargé'),
    h('p', { attrs: { class: 'muted small' } }, 'Le fichier est lu localement par le navigateur et n\'est envoyé nulle part. Utile pour contrôler une image ISO ou un binaire avant installation.'),
    h('div', { attrs: { class: 'form-grid' } },
      field('enc-file', 'Fichier', file),
      field('enc-expected', 'Empreinte attendue (optionnelle)', expected, 'SHA-256, SHA-384 ou SHA-512 : l\'algorithme est déduit de la longueur.'),
    ),
    result,
  );
}

export function mountEncoding(container: HTMLElement): void {
  const codec = mountCodec();
  container.append(codec.element, mountTextHash(codec.input), mountFileHash());
}
