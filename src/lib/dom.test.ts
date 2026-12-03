import { describe, expect, it } from 'vitest';
import { isAllowedAttribute, isForbiddenTag, isSafeHref } from './dom';

describe('dom : politique de balises', () => {
  it.each(['script', 'SCRIPT', 'iframe', 'object', 'embed', 'style', 'link', 'base', 'template'])(
    'refuse <%s>',
    (tag) => expect(isForbiddenTag(tag)).toBe(true),
  );
  it.each(['div', 'input', 'textarea', 'button', 'pre', 'code', 'table'])('accepte <%s>', (tag) =>
    expect(isForbiddenTag(tag)).toBe(false),
  );
});

describe('dom : politique d\'attributs', () => {
  it.each(['onclick', 'ONLOAD', 'onerror', 'onfocus'])('refuse le gestionnaire inline %s', (name) =>
    expect(isAllowedAttribute(name)).toBe(false),
  );
  it.each(['style', 'src', 'srcdoc', 'action', 'formaction', 'xlink:href', 'data', 'is'])(
    'refuse l\'attribut à risque %s',
    (name) => expect(isAllowedAttribute(name)).toBe(false),
  );
  it.each(['class', 'id', 'aria-label', 'aria-current', 'data-state', 'data-tool-id', 'spellcheck', 'label', 'aria-keyshortcuts'])(
    'accepte %s',
    (name) => expect(isAllowedAttribute(name)).toBe(true),
  );
  it('refuse les aria-/data- mal formés', () => {
    expect(isAllowedAttribute('data-')).toBe(false);
    expect(isAllowedAttribute('aria-x"y')).toBe(false);
  });
});

describe('dom : liens', () => {
  it.each(['#/cidr', '#/jwt', '#section-1', '#'])('accepte le fragment %s', (href) =>
    expect(isSafeHref(href)).toBe(true),
  );
  it.each([
    'javascript:alert(1)',
    'JaVaScRiPt:alert(1)',
    ' javascript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'https://evil.example',
    '//evil.example',
    '/#/cidr',
    '#/cidr"><x',
  ])('refuse %s', (href) => expect(isSafeHref(href)).toBe(false));
});
