import {
  checkbox, codeBlock, field, messageList, readSelect, replaceContent, selectInput, textArea, textInput,
  type SelectOption,
} from '../../lib/components';
import { h } from '../../lib/dom';
import { LIBRARY, SAMPLES, type SampleId } from './library';
import {
  MAX_MATCHES, MAX_TEXT_LENGTH, REGEX_FLAGS, TIME_BUDGET_MS, analyzeRedos, compile, grepCommands, runRegex, segments,
  topValues, type MatchInfo, type RegexFlag, type RunResult,
} from './regex';

const NUMBER = new Intl.NumberFormat('fr-FR');
const DEBOUNCE_MS = 150;
/** Lignes du tableau des groupes : au-delà, le détail est illisible et ralentit l'affichage. */
const TABLE_ROWS = 100;
const SAMPLE_IDS = SAMPLES.map((s) => s.id);

const FLAG_LABEL: Readonly<Record<RegexFlag, { label: string; hint: string }>> = {
  g: { label: 'g (global)', hint: 'Toutes les correspondances, pas seulement la première.' },
  i: { label: 'i (insensible à la casse)', hint: 'FAILED et failed sont équivalents (grep -i).' },
  m: { label: 'm (multiligne)', hint: '^ et $ marquent le début et la fin de CHAQUE ligne.' },
};

const SAMPLE_OPTIONS: readonly SelectOption<SampleId>[] = SAMPLES.map((s) => ({ value: s.id, label: s.label }));

function groupNames(matches: readonly MatchInfo[]): { count: number; names: string[] } {
  const count = matches.reduce((max, m) => Math.max(max, m.groups.length), 0);
  const names = matches[0]?.named ? Object.keys(matches[0].named) : [];
  return { count, names };
}

function summary(run: RunResult): string {
  const plural = (n: number, word: string): string => `${NUMBER.format(n)} ${word}${n > 1 ? 's' : ''}`;
  return `${plural(run.matches.length, 'correspondance')} sur ${plural(run.matchedLines, 'ligne')} (texte de ${plural(run.totalLines, 'ligne')}), en ${run.elapsedMs.toLocaleString('fr-FR', { maximumFractionDigits: 1 })} ms.`;
}

function groupsTable(matches: readonly MatchInfo[]): HTMLElement | null {
  const { count, names } = groupNames(matches);
  if (count === 0) return null;
  const nameOf = (index: number): string => {
    // Les groupes nommés sont aussi numérotés : on les retrouve par position dans la première correspondance.
    const first = matches[0]!;
    const value = first.groups[index];
    const name = names.find((n) => first.named?.[n] === value && value !== undefined);
    return name ? `$${index + 1} (${name})` : `$${index + 1}`;
  };
  return h('section', { attrs: { class: 'section' } },
    h('h2', { attrs: { class: 'section-title' } }, 'Groupes capturés'),
    matches.length > TABLE_ROWS ? h('p', { attrs: { class: 'muted small' } }, `${TABLE_ROWS} premières correspondances sur ${NUMBER.format(matches.length)}.`) : null,
    h('div', { attrs: { class: 'table-scroll' } },
      h('table', { attrs: { class: 'doc-table rx-groups' } },
        h('thead', null, h('tr', null,
          h('th', { attrs: { scope: 'col' } }, 'Ligne'),
          h('th', { attrs: { scope: 'col' } }, 'Correspondance'),
          Array.from({ length: count }, (_, i) => h('th', { attrs: { scope: 'col' } }, nameOf(i))),
        )),
        h('tbody', null, matches.slice(0, TABLE_ROWS).map((m) => h('tr', null,
          h('td', { attrs: { class: 'mono' } }, String(m.line)),
          h('td', { attrs: { class: 'mono' } }, m.text),
          Array.from({ length: count }, (_, i) => h('td', { attrs: { class: 'mono' } }, m.groups[i] ?? h('span', { attrs: { class: 'muted' } }, '(non capturé)'))),
        ))),
      ),
    ),
  );
}

function frequencies(matches: readonly MatchInfo[]): HTMLElement | null {
  const { count } = groupNames(matches);
  const groups = count === 0 ? [0] : Array.from({ length: Math.min(count, 3) }, (_, i) => i + 1);
  const tables = groups.map((group) => {
    const top = topValues(matches, group);
    if (top.length === 0) return null;
    return h('table', { attrs: { class: 'doc-table rx-top' } },
      h('caption', { attrs: { class: 'doc-caption' } }, group === 0 ? 'Correspondance complète' : `Groupe $${group}`),
      h('thead', null, h('tr', null, h('th', { attrs: { scope: 'col' } }, 'Valeur'), h('th', { attrs: { scope: 'col' } }, 'Occurrences'))),
      h('tbody', null, top.map((t) => h('tr', null, h('td', { attrs: { class: 'mono' } }, t.value), h('td', null, NUMBER.format(t.count))))),
    );
  });
  if (tables.every((t) => t === null)) return null;
  return h('section', { attrs: { class: 'section' } },
    h('h2', { attrs: { class: 'section-title' } }, 'Valeurs les plus fréquentes'),
    h('div', { attrs: { class: 'rx-top-grid' } }, tables),
  );
}

export function mountRegex(container: HTMLElement): () => void {
  const first = LIBRARY[0]!;
  const pattern = textInput({ id: 'rx-pattern', value: first.pattern, placeholder: 'Failed password for (\\S+) from (\\S+)', describedBy: 'rx-pattern-hint' });
  const flags = REGEX_FLAGS.map((flag) => ({ flag, ...checkbox(`rx-flag-${flag}`, FLAG_LABEL[flag].label, first.flags.includes(flag), FLAG_LABEL[flag].hint) }));
  const sample = selectInput('rx-sample', SAMPLE_OPTIONS, first.sample);
  const text = textArea({ id: 'rx-text', rows: 10, value: SAMPLES.find((s) => s.id === first.sample)!.text, describedBy: 'rx-text-hint' });
  const file = textInput({ id: 'rx-file', value: SAMPLES.find((s) => s.id === first.sample)!.file, placeholder: '/var/log/auth.log', describedBy: 'rx-file-hint' });
  const force = checkbox('rx-force', 'Exécuter malgré le risque', false, 'Le navigateur peut rester figé plusieurs secondes : à réserver à un texte court.');
  force.element.hidden = true;
  const note = h('p', { attrs: { class: 'field-hint rx-note', 'aria-live': 'polite' } }, first.note);

  const redos = h('div', { attrs: { 'aria-live': 'polite' } });
  const status = h('p', { attrs: { class: 'doc-status', role: 'status' } });
  const highlight = h('pre', { attrs: { class: 'code rx-highlight', tabindex: 0, 'aria-label': 'Texte avec les correspondances surlignées' } });
  const details = h('div');
  const grepFilter = codeBlock('Filtrer le journal (grep)');
  const grepCount = codeBlock('Compter les valeurs (grep, sort, uniq)');
  const grepNotes = h('div', { attrs: { 'aria-live': 'polite' } });
  const grepOutputs = h('div', { attrs: { class: 'outputs' } }, grepFilter.element, grepCount.element);
  const results = h('div', null,
    h('section', { attrs: { class: 'section' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Correspondances'),
      status,
      highlight,
    ),
    details,
  );

  const currentFlags = (): RegexFlag[] => flags.filter((f) => f.input.checked).map((f) => f.flag);

  const update = (): void => {
    const flagList = currentFlags();
    // Commandes grep : indépendantes de l'exécution dans le navigateur.
    const grep = grepCommands(pattern.value, flagList, file.value.trim());
    if (grep.ok) {
      grepOutputs.hidden = false;
      grepFilter.set(grep.value.filter);
      grepCount.set(grep.value.count);
      replaceContent(grepNotes, messageList('info', grep.value.notes));
    } else {
      grepOutputs.hidden = true;
      replaceContent(grepNotes, pattern.value === '' ? null : messageList('warning', [grep.error]));
    }

    const compiled = compile(pattern.value, flagList);
    if (!compiled.ok) {
      pattern.setAttribute('aria-invalid', 'true');
      force.element.hidden = true;
      results.hidden = true;
      replaceContent(redos, messageList('error', [compiled.error]));
      return;
    }
    pattern.removeAttribute('aria-invalid');
    const report = analyzeRedos(pattern.value);
    force.element.hidden = report.blocking.length === 0;
    replaceContent(redos,
      messageList('error', report.blocking.map((b) => `Exécution bloquée (risque de ReDoS) : ${b}`)),
      messageList('warning', report.warnings),
    );
    if (report.blocking.length > 0 && !force.input.checked) {
      results.hidden = true;
      return;
    }
    if (text.value.length > MAX_TEXT_LENGTH) {
      results.hidden = true;
      replaceContent(redos, messageList('error', [`Texte trop long : ${NUMBER.format(MAX_TEXT_LENGTH)} caractères au maximum. Pour un journal complet, utilisez la commande grep proposée.`]));
      return;
    }
    results.hidden = false;
    const run = runRegex(compiled.value, text.value);
    const notes = [
      run.truncated ? `Affichage limité aux ${NUMBER.format(MAX_MATCHES)} premières correspondances.` : null,
      run.timedOut ? `Recherche interrompue après ${TIME_BUDGET_MS} ms : résultats partiels. Le motif est probablement trop coûteux.` : null,
      !flagList.includes('g') && run.matches.length > 0 ? 'Sans le drapeau g, seule la première correspondance est recherchée.' : null,
    ].filter((n): n is string => n !== null);
    setStatus(summary(run), notes);
    replaceContent(highlight, segments(text.value, run.matches).map((s) => (s.match ? h('mark', null, s.text) : s.text)));
    replaceContent(details, groupsTable(run.matches), frequencies(run.matches));
  };
  const setStatus = (main: string, notes: readonly string[]): void => {
    replaceContent(status, main, notes.length > 0 ? h('span', { attrs: { class: 'muted' } }, ` ${notes.join(' ')}`) : null);
  };

  let timer: number | undefined;
  const schedule = (): void => {
    window.clearTimeout(timer);
    timer = window.setTimeout(update, DEBOUNCE_MS);
  };

  const loadSample = (id: SampleId): void => {
    const s = SAMPLES.find((x) => x.id === id)!;
    text.value = s.text;
    file.value = s.file;
    sample.value = id;
  };
  sample.addEventListener('change', () => {
    loadSample(readSelect(sample, SAMPLE_IDS, 'auth'));
    update();
  });

  const library = h('ul', { attrs: { class: 'rx-library' } }, LIBRARY.map((entry) => {
    const button = h('button', { attrs: { type: 'button', class: 'btn tool-link-btn', 'aria-describedby': null } }, entry.label);
    button.addEventListener('click', () => {
      pattern.value = entry.pattern;
      for (const f of flags) f.input.checked = entry.flags.includes(f.flag);
      loadSample(entry.sample);
      replaceContent(note, entry.note, ' ', h('span', { attrs: { class: 'muted' } }, 'Équivalent grep -E : '), h('code', null, entry.ere));
      force.input.checked = false;
      update();
    });
    return h('li', null, button);
  }));

  const form = h('div', { attrs: { class: 'form-grid form-grid-wide' } },
    h('div', { attrs: { class: 'rx-pattern-row' } },
      field('rx-pattern', 'Expression régulière', pattern, 'Syntaxe JavaScript, sans les barres obliques /…/. Groupes : (…) ; groupe nommé : (?<nom>…).'),
      h('div', { attrs: { class: 'rx-flags', role: 'group', 'aria-label': 'Drapeaux' } }, flags.map((f) => f.element)),
      note,
      force.element,
    ),
    field('rx-sample', 'Journal d\'exemple', sample, 'Remplace le texte ci-dessous par un extrait fictif.'),
    field('rx-text', 'Texte à analyser', text, `Collez des lignes de journal (${NUMBER.format(MAX_TEXT_LENGTH)} caractères au maximum). Rien ne quitte le navigateur.`),
  );
  form.addEventListener('input', schedule);
  for (const f of flags) f.input.addEventListener('change', update);
  force.input.addEventListener('change', update);
  file.addEventListener('input', schedule);

  container.append(
    form,
    redos,
    results,
    h('section', { attrs: { class: 'section' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Équivalent en ligne de commande'),
      h('div', { attrs: { class: 'form-grid form-grid-single' } },
        field('rx-file', 'Fichier journal', file, 'Chemin absolu du journal sur le serveur (Debian/Ubuntu : /var/log/auth.log ; RHEL : /var/log/secure).'),
      ),
      grepNotes,
      grepOutputs,
    ),
    h('section', { attrs: { class: 'section' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Bibliothèque de motifs'),
      h('p', { attrs: { class: 'muted small' } }, 'Un clic charge le motif, ses drapeaux et le journal d\'exemple correspondant.'),
      library,
    ),
  );
  update();
  return () => window.clearTimeout(timer);
}
