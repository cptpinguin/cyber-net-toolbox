import { copyText } from './clipboard';
import { append, clear, h, setText, type Child } from './dom';
import { SEVERITY_LABEL, sortFindings, type Finding } from './findings';

const FEEDBACK_MS = 1500;

/**
 * Bouton "Copier" réutilisable. `getText` est évalué au clic pour copier
 * toujours la valeur courante de la sortie associée.
 */
export function copyButton(getText: () => string, label = 'Copier', accessibleName?: string): HTMLButtonElement {
  let timer: number | undefined;
  const button = h('button', {
    attrs: { type: 'button', class: 'btn btn-copy', 'aria-label': accessibleName ?? null },
  }, label);
  button.addEventListener('click', () => {
    void copyText(getText()).then((ok) => {
      button.textContent = ok ? 'Copié' : 'Échec';
      button.dataset['state'] = ok ? 'ok' : 'error';
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        button.textContent = label;
        delete button.dataset['state'];
      }, FEEDBACK_MS);
    });
  });
  return button;
}

/** Attributs communs à tous les champs techniques : pas d'autocorrection ni d'historique. */
const TECHNICAL_INPUT = {
  type: 'text',
  autocomplete: 'off',
  autocapitalize: 'off',
  autocorrect: 'off',
  spellcheck: 'false',
} as const;

export interface TextInputOptions {
  readonly id: string;
  readonly value?: string;
  readonly placeholder?: string;
  readonly describedBy?: string;
}

export function textInput(options: TextInputOptions): HTMLInputElement {
  return h('input', {
    attrs: {
      ...TECHNICAL_INPUT,
      id: options.id,
      class: 'input mono',
      value: options.value ?? '',
      placeholder: options.placeholder ?? null,
      'aria-describedby': options.describedBy ?? null,
    },
  });
}

export interface SelectOption<T extends string> {
  readonly value: T;
  readonly label: string;
}

export interface TextAreaOptions extends TextInputOptions {
  readonly rows?: number;
}

export function textArea(options: TextAreaOptions): HTMLTextAreaElement {
  const area = h('textarea', {
    attrs: {
      id: options.id,
      class: 'input mono textarea',
      rows: options.rows ?? 4,
      autocomplete: 'off',
      autocapitalize: 'off',
      autocorrect: 'off',
      spellcheck: 'false',
      placeholder: options.placeholder ?? null,
      'aria-describedby': options.describedBy ?? null,
    },
  });
  // La valeur est affectée par propriété DOM (texte brut), jamais comme contenu HTML.
  area.value = options.value ?? '';
  return area;
}

export function checkbox(id: string, label: string, checked = false, hint?: string): { element: HTMLElement; input: HTMLInputElement } {
  const input = h('input', { attrs: { type: 'checkbox', id, class: 'checkbox', checked } });
  const element = h('div', { attrs: { class: 'field field-checkbox' } },
    h('div', { attrs: { class: 'checkbox-row' } }, input, h('label', { attrs: { for: id } }, label)),
    hint ? h('p', { attrs: { class: 'field-hint' } }, hint) : null,
  );
  return { element, input };
}

/** Liste de constats triés par gravité (critique en premier). */
export function findingList(findings: readonly Finding[], prefix?: (finding: Finding) => string | null): HTMLElement {
  return h('ul', { attrs: { class: 'findings' } },
    sortFindings(findings).map((finding) => {
      const scope = prefix?.(finding) ?? null;
      return h('li', { attrs: { class: `finding finding-${finding.severity}` } },
        h('span', { attrs: { class: `badge badge-${finding.severity}` } }, SEVERITY_LABEL[finding.severity]),
        h('div', { attrs: { class: 'finding-body' } },
          h('p', { attrs: { class: 'finding-title' } }, scope ? h('code', null, scope) : null, scope ? ' ' : null, finding.title),
          finding.detail ? h('p', { attrs: { class: 'finding-detail' } }, finding.detail) : null,
        ),
      );
    }),
  );
}

export function selectInput<T extends string>(id: string, options: readonly SelectOption<T>[], initial: T): HTMLSelectElement {
  return h('select', { attrs: { id, class: 'input' } },
    options.map((o) => h('option', { attrs: { value: o.value, selected: o.value === initial } }, o.label)),
  );
}

/** Lit une valeur de <select> en la validant contre la liste autorisée. */
export function readSelect<T extends string>(select: HTMLSelectElement, allowed: readonly T[], fallback: T): T {
  return allowed.find((v) => v === select.value) ?? fallback;
}

export function field(id: string, label: string, control: HTMLElement, hint?: string): HTMLDivElement {
  return h('div', { attrs: { class: 'field' } },
    h('label', { attrs: { for: id, class: 'field-label' } }, label),
    control,
    hint ? h('p', { attrs: { class: 'field-hint', id: `${id}-hint` } }, hint) : null,
  );
}

/** Zone de messages annoncée aux lecteurs d'écran (erreurs / avertissements). */
export function messageList(kind: 'error' | 'warning' | 'info', messages: readonly string[]): HTMLElement | null {
  if (messages.length === 0) return null;
  return h('ul', { attrs: { class: `messages messages-${kind}`, role: kind === 'error' ? 'alert' : 'status' } },
    messages.map((m) => h('li', null, m)),
  );
}

/** Bloc de code copiable dont le contenu est mis à jour par `set()`. */
export interface CodeBlock {
  readonly element: HTMLElement;
  set(text: string): void;
}

export function codeBlock(title: string, initial = ''): CodeBlock {
  let current = initial;
  const code = h('code', null, initial);
  const element = h('section', { attrs: { class: 'code-block' } },
    h('header', { attrs: { class: 'code-block-header' } },
      h('h3', { attrs: { class: 'code-block-title' } }, title),
      copyButton(() => current, 'Copier', `Copier : ${title}`),
    ),
    h('pre', { attrs: { class: 'code' } }, code),
  );
  return {
    element,
    set(text: string) {
      current = text;
      setText(code, text);
    },
  };
}

/** Remplace le contenu d'une région par de nouveaux enfants (texte = nœuds texte). */
export function replaceContent(region: Element, ...children: readonly Child[]): void {
  clear(region);
  append(region, ...children);
}
