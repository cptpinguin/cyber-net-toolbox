/**
 * Fabrique DOM sûre : SEUL point de construction d'éléments de l'application.
 *
 * Garanties :
 *  - les enfants de type chaîne deviennent des nœuds texte (createTextNode) :
 *    une entrée utilisateur n'est jamais interprétée comme du HTML ;
 *  - seuls les attributs d'une liste fermée sont acceptés (aucun on*, style, src) ;
 *  - `href` n'accepte que des fragments internes (#...), jamais javascript: ;
 *  - les balises capables d'exécuter ou de charger du contenu sont refusées.
 *
 * Toute violation lève une UnsafeDomError : mieux vaut un crash visible en
 * développement qu'une injection silencieuse en production.
 */

export class UnsafeDomError extends Error {
  override name = 'UnsafeDomError';
}

const FORBIDDEN_TAGS: ReadonlySet<string> = new Set([
  'script', 'style', 'iframe', 'frame', 'frameset', 'object', 'embed',
  'link', 'meta', 'base', 'template', 'portal', 'img', 'video', 'audio', 'source',
]);

const ALLOWED_ATTRIBUTES: ReadonlySet<string> = new Set([
  'id', 'class', 'title', 'role', 'tabindex', 'hidden', 'lang', 'dir', 'for', 'href',
  'type', 'name', 'value', 'placeholder', 'autocomplete', 'spellcheck', 'autocapitalize',
  'autocorrect', 'inputmode', 'enterkeyhint', 'min', 'max', 'step', 'minlength', 'maxlength',
  'pattern', 'required', 'readonly', 'disabled', 'checked', 'selected', 'multiple',
  'rows', 'cols', 'wrap', 'open', 'datetime', 'colspan', 'rowspan', 'scope', 'start',
  // Texte pur : intitulé d'un <optgroup> (menus des panneaux du mode scindé).
  'label',
]);

const ARIA_OR_DATA = /^(aria|data)-[a-z0-9]+(-[a-z0-9]+)*$/;

export function isForbiddenTag(tag: string): boolean {
  return FORBIDDEN_TAGS.has(tag.toLowerCase());
}

export function isAllowedAttribute(name: string): boolean {
  const lower = name.toLowerCase();
  if (lower.startsWith('on')) return false;
  return ALLOWED_ATTRIBUTES.has(lower) || ARIA_OR_DATA.test(lower);
}

/** Seuls les liens internes par fragment sont autorisés : "#/cidr", "#section". */
export function isSafeHref(value: string): boolean {
  return /^#[A-Za-z0-9/_-]*$/.test(value);
}

export type AttrValue = string | number | boolean | null | undefined;
export type Child = Node | string | number | null | undefined | false | readonly Child[];

type Listeners = {
  readonly [E in keyof HTMLElementEventMap]?: (event: HTMLElementEventMap[E]) => void;
};

export interface ElementOptions {
  readonly attrs?: Readonly<Record<string, AttrValue>>;
  readonly on?: Listeners;
}

function setAttribute(el: Element, name: string, value: AttrValue): void {
  if (!isAllowedAttribute(name)) {
    throw new UnsafeDomError(`Attribut refusé : "${name}"`);
  }
  if (value === null || value === undefined || value === false) return;
  const text = value === true ? '' : String(value);
  if (name.toLowerCase() === 'href' && !isSafeHref(text)) {
    throw new UnsafeDomError(`href refusé (fragment interne uniquement) : "${text}"`);
  }
  el.setAttribute(name, text);
}

/** Ajoute des enfants ; les chaînes et nombres deviennent des nœuds texte. */
export function append(parent: Node, ...children: readonly Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) {
      append(parent, ...(child as readonly Child[]));
    } else if (typeof child === 'string' || typeof child === 'number') {
      parent.appendChild(document.createTextNode(String(child)));
    } else {
      parent.appendChild(child as Node);
    }
  }
}

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  options?: ElementOptions | null,
  ...children: readonly Child[]
): HTMLElementTagNameMap[K] {
  if (isForbiddenTag(tag)) {
    throw new UnsafeDomError(`Balise refusée : <${tag}>`);
  }
  const el = document.createElement(tag);
  if (options?.attrs) {
    for (const [name, value] of Object.entries(options.attrs)) {
      setAttribute(el, name, value);
    }
  }
  if (options?.on) {
    for (const [type, listener] of Object.entries(options.on)) {
      if (listener) el.addEventListener(type, listener as EventListener);
    }
  }
  append(el, ...children);
  return el;
}

/** Remplace tout le contenu d'un nœud par du texte brut. */
export function setText(el: Node, value: string): void {
  el.textContent = value;
}

/** Vide un élément (sans passer par une affectation HTML). */
export function clear(el: Element): void {
  el.replaceChildren();
}
