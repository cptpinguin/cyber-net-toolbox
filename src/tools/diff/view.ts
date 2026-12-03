import { checkbox, codeBlock, field, messageList, replaceContent, textArea } from '../../lib/components';
import { h } from '../../lib/dom';
import { MAX_LINES, diffLines, unifiedDiff, type DiffLine } from './diff';

const NUMBER = new Intl.NumberFormat('fr-FR');
/** Au-delà, l'affichage ligne à ligne masque les longues zones inchangées. */
const CONTEXT = 3;
const FOLD_MIN = 2 * CONTEXT + 4;

const BEFORE = [
  'Port 22',
  'PermitRootLogin yes',
  'PasswordAuthentication yes',
  'X11Forwarding yes',
  'UsePAM yes',
  'Subsystem sftp /usr/lib/openssh/sftp-server',
].join('\n');
const AFTER = [
  'Port 22',
  'PermitRootLogin no',
  'PasswordAuthentication no',
  'X11Forwarding yes',
  'UsePAM yes',
  'AllowUsers admin',
  'Subsystem sftp /usr/lib/openssh/sftp-server',
].join('\n');

const SIGN: Readonly<Record<DiffLine['kind'], string>> = { equal: ' ', add: '+', del: '-' };

/** Replie les longues zones inchangées en gardant CONTEXT lignes autour de chaque changement. */
function foldedRows(lines: readonly DiffLine[], showAll: boolean): (DiffLine | { readonly hidden: number })[] {
  if (showAll) return [...lines];
  const keep = new Array<boolean>(lines.length).fill(false);
  lines.forEach((l, i) => {
    if (l.kind === 'equal') return;
    for (let k = Math.max(0, i - CONTEXT); k <= Math.min(lines.length - 1, i + CONTEXT); k += 1) keep[k] = true;
  });
  const out: (DiffLine | { readonly hidden: number })[] = [];
  let run = 0;
  const flush = (): void => {
    if (run > 0) out.push({ hidden: run });
    run = 0;
  };
  lines.forEach((l, i) => {
    if (keep[i]) {
      flush();
      out.push(l);
    } else run += 1;
  });
  flush();
  // Une zone repliée trop courte n'apporte rien : on l'affiche.
  return out.some((r) => 'hidden' in r && r.hidden >= FOLD_MIN) ? out : [...lines];
}

export function mountDiff(container: HTMLElement): () => void {
  const before = textArea({ id: 'diff-before', rows: 12, value: BEFORE, describedBy: 'diff-before-hint' });
  const after = textArea({ id: 'diff-after', rows: 12, value: AFTER, describedBy: 'diff-after-hint' });
  const ignoreWs = checkbox('diff-ignore-ws', 'Ignorer les espaces de fin de ligne', false, 'Équivalent de diff --ignore-trailing-space (-Z) : utile après un copier-coller depuis un terminal.');
  const showAll = checkbox('diff-show-all', 'Afficher toutes les lignes', false, 'Sinon, les longues zones inchangées sont repliées (3 lignes de contexte, comme diff -u).');
  const swap = h('button', { attrs: { type: 'button', class: 'btn' } }, 'Inverser avant / après');

  const counters = h('p', { attrs: { class: 'diff-counters', role: 'status' } });
  const messages = h('div', { attrs: { 'aria-live': 'polite' } });
  const table = h('div', { attrs: { class: 'table-scroll diff-scroll' } });
  const unified = codeBlock('Format unifié (diff -u)');
  const results = h('div', null,
    h('section', { attrs: { class: 'section' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Différences ligne par ligne'),
      counters,
      table,
    ),
    h('section', { attrs: { class: 'section' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Sortie unifiée'),
      unified.element,
    ),
  );

  const update = (): void => {
    const result = diffLines(before.value, after.value, { ignoreTrailingWhitespace: ignoreWs.input.checked });
    if (!result.ok) {
      results.hidden = true;
      replaceContent(messages, messageList('error', [result.error]));
      return;
    }
    results.hidden = false;
    const { stats, identical, crlf, lines } = result.value;
    replaceContent(counters,
      h('span', { attrs: { class: 'diff-count diff-count-add' } }, `+${NUMBER.format(stats.added)} ajoutée${stats.added > 1 ? 's' : ''}`),
      h('span', { attrs: { class: 'diff-count diff-count-del' } }, `-${NUMBER.format(stats.removed)} supprimée${stats.removed > 1 ? 's' : ''}`),
      h('span', { attrs: { class: 'diff-count' } }, `${NUMBER.format(stats.unchanged)} inchangée${stats.unchanged > 1 ? 's' : ''}`),
    );
    replaceContent(messages,
      identical ? messageList('info', ['Les deux textes sont identiques' + (ignoreWs.input.checked ? ' (espaces de fin de ligne ignorés).' : '.')]) : null,
      crlf ? messageList('warning', ['Fins de ligne Windows (CRLF) détectées : elles sont normalisées pour la comparaison. Sur un serveur Linux, un script en CRLF échoue souvent (« bad interpreter ») ; dos2unix le convertit.']) : null,
    );
    replaceContent(table, h('table', { attrs: { class: 'diff-table' } },
      h('caption', { attrs: { class: 'visually-hidden' } }, 'Comparaison ligne par ligne : numéro avant, numéro après, signe, contenu'),
      h('thead', null, h('tr', null,
        h('th', { attrs: { scope: 'col' } }, 'Avant'),
        h('th', { attrs: { scope: 'col' } }, 'Après'),
        h('th', { attrs: { scope: 'col' } }, h('span', { attrs: { class: 'visually-hidden' } }, 'Type')),
        h('th', { attrs: { scope: 'col' } }, 'Ligne'),
      )),
      h('tbody', null, foldedRows(lines, showAll.input.checked).map((row) => {
        if ('hidden' in row) {
          return h('tr', { attrs: { class: 'diff-fold' } },
            h('td', { attrs: { colspan: 4 } }, `… ${NUMBER.format(row.hidden)} lignes inchangées masquées …`));
        }
        return h('tr', { attrs: { class: `diff-${row.kind}` } },
          h('td', { attrs: { class: 'diff-no' } }, row.oldNo === null ? '' : String(row.oldNo)),
          h('td', { attrs: { class: 'diff-no' } }, row.newNo === null ? '' : String(row.newNo)),
          h('td', { attrs: { class: 'diff-sign', 'aria-label': row.kind === 'add' ? 'ajoutée' : row.kind === 'del' ? 'supprimée' : 'inchangée' } }, SIGN[row.kind]),
          h('td', { attrs: { class: 'diff-text' } }, row.text),
        );
      })),
    ));
    unified.set(identical ? '(aucune différence)' : unifiedDiff(result.value, { before: 'avant', after: 'après' }));
  };

  let timer: number | undefined;
  const schedule = (): void => {
    window.clearTimeout(timer);
    timer = window.setTimeout(update, 200);
  };
  before.addEventListener('input', schedule);
  after.addEventListener('input', schedule);
  ignoreWs.input.addEventListener('change', update);
  showAll.input.addEventListener('change', update);
  swap.addEventListener('click', () => {
    [before.value, after.value] = [after.value, before.value];
    update();
  });

  container.append(
    h('div', { attrs: { class: 'diff-inputs' } },
      field('diff-before', 'Texte d\'origine (avant)', before, `Jusqu'à ${NUMBER.format(MAX_LINES)} lignes, par exemple la configuration actuelle.`),
      field('diff-after', 'Texte modifié (après)', after, 'Par exemple la version proposée ou celle d\'un autre serveur.'),
    ),
    h('div', { attrs: { class: 'diff-options' } }, swap, ignoreWs.element, showAll.element),
    messages,
    results,
  );
  update();
  return () => window.clearTimeout(timer);
}
