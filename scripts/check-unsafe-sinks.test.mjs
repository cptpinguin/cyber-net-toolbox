import { describe, expect, it } from 'vitest';
import { scanText } from './check-unsafe-sinks.mjs';

const ids = (text, kind = 'source') => scanText(text, kind).map((f) => f.id);

describe('check-unsafe-sinks : code source', () => {
  it.each([
    ['el.innerHTML = payload;', 'inner-html'],
    ['el.outerHTML = payload;', 'outer-html'],
    ['el.insertAdjacentHTML("beforeend", x);', 'insert-adjacent-html'],
    ['el.setHTMLUnsafe(x);', 'set-html-unsafe'],
    ['range.createContextualFragment(x);', 'contextual-fragment'],
    ['document.write(x);', 'document-write'],
    ['const r = eval(code);', 'eval'],
    ['const f = new Function("a", body);', 'new-function'],
    ['setTimeout("alert(1)", 10);', 'string-timer'],
    ['frame.srcdoc = html;', 'srcdoc'],
    ['el.setAttribute("onclick", js);', 'on-attribute'],
  ])('détecte %s', (code, expected) => {
    expect(ids(code)).toContain(expected);
  });

  it.each([
    'el.textContent = payload;',
    'const node = document.createTextNode(payload);',
    '// Ne jamais utiliser innerHTML ici (commentaire)',
    'retrieval(x); medieval(y);',
    'setTimeout(() => done(), 10);',
    'el.setAttribute("aria-label", label);',
  ])('ignore le code sûr : %s', (code) => {
    expect(ids(code)).toEqual([]);
  });

  it('rapporte le numéro de ligne exact', () => {
    const findings = scanText('const a = 1;\nconst b = 2;\nel.innerHTML = a;', 'source');
    expect(findings).toHaveLength(1);
    expect(findings[0]?.line).toBe(3);
  });
});

describe('check-unsafe-sinks : HTML', () => {
  it('accepte un script externe', () => {
    expect(ids('<script type="module" src="/src/main.ts"></script>', 'html')).toEqual([]);
  });
  it.each([
    ['<script>alert(1)</script>', 'inline-script'],
    ['<button onclick="x()">', 'inline-handler'],
    ['<div style="color:red">', 'inline-style-attr'],
    ['<style>body{}</style>', 'inline-style-tag'],
  ])('détecte %s', (html, expected) => {
    expect(ids(html, 'html')).toContain(expected);
  });
});
