#!/usr/bin/env node
/**
 * Contrôle statique anti-XSS et anti-exfiltration : échoue (code 1) si le code
 * contient un appel réseau, une navigation hors document, ou un
 * "sink" capable d'interpréter une chaîne comme du HTML ou du code.
 * Exécuté sur src/ (avant build) et sur dist/ (après build : couvre aussi le
 * code injecté par Vite ou une dépendance).
 *
 * Ce n'est pas un analyseur syntaxique : c'est une barrière volontairement
 * grossière et sans dépendance. La protection d'exécution reste assurée par
 * Trusted Types (CSP). Les motifs ciblent les accès réels (point, parenthèse)
 * pour éviter les faux positifs dans les commentaires.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { extname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

/** @type {ReadonlyArray<{ id: string, pattern: RegExp, reason: string }>} */
export const SOURCE_RULES = [
  { id: 'inner-html', pattern: /\.innerHTML\b/, reason: 'interprète une chaîne comme du HTML' },
  { id: 'outer-html', pattern: /\.outerHTML\b/, reason: 'interprète une chaîne comme du HTML' },
  { id: 'insert-adjacent-html', pattern: /\binsertAdjacentHTML\s*\(/, reason: 'interprète une chaîne comme du HTML' },
  { id: 'set-html-unsafe', pattern: /\b(setHTMLUnsafe|parseHTMLUnsafe)\s*\(/, reason: 'interprète une chaîne comme du HTML' },
  { id: 'contextual-fragment', pattern: /\bcreateContextualFragment\s*\(/, reason: 'interprète une chaîne comme du HTML' },
  { id: 'document-write', pattern: /\bdocument\s*\.\s*write(ln)?\s*\(/, reason: 'écrit du HTML brut dans le document' },
  { id: 'eval', pattern: /(^|[^.\w])eval\s*\(/, reason: 'exécute une chaîne comme du code' },
  { id: 'new-function', pattern: /\bnew\s+Function\s*\(/, reason: 'exécute une chaîne comme du code' },
  { id: 'string-timer', pattern: /\bset(Timeout|Interval)\s*\(\s*['"`]/, reason: 'exécute une chaîne comme du code' },
  { id: 'srcdoc', pattern: /\.srcdoc\b/, reason: 'injecte un document HTML dans une iframe' },
  { id: 'on-attribute', pattern: /setAttribute\s*\(\s*['"`]on/i, reason: 'gestionnaire d\'événement inline' },
  // Invariant 1 (aucune requête sortante) : la CSP connect-src 'none' bloque
  // ces API à l'exécution ; ces règles les refusent dès le build.
  { id: 'net-fetch', pattern: /\bfetch\s*\(/, reason: 'requête réseau (invariant 1)' },
  { id: 'net-xhr', pattern: /\bXMLHttpRequest\b/, reason: 'requête réseau (invariant 1)' },
  { id: 'net-websocket', pattern: /\bWebSocket(Stream)?\b/, reason: 'connexion réseau (invariant 1)' },
  { id: 'net-beacon', pattern: /\bsendBeacon\b/, reason: 'requête réseau (invariant 1)' },
  { id: 'net-eventsource', pattern: /\bEventSource\b/, reason: 'connexion réseau (invariant 1)' },
  { id: 'net-webrtc', pattern: /\bRTC(PeerConnection|DataChannel)\b/, reason: 'canal WebRTC (invariant 1)' },
  { id: 'net-worker', pattern: /\b(importScripts|new\s+(Shared)?Worker)\s*\(/, reason: 'chargement de script tiers (invariant 1)' },
  // La CSP ne bloque PAS la navigation de premier niveau (navigate-to n'a
  // jamais été implémenté) : location.href = "https://x/?donnees" exfiltre.
  // Seul location.hash (navigation interne au document) est autorisé.
  { id: 'nav-location', pattern: /\blocation\s*\.\s*(href\s*=(?!=)|assign\s*\(|replace\s*\()|\blocation\s*=(?!=)/, reason: 'navigation hors document : canal d\'exfiltration non couvert par la CSP' },
  { id: 'nav-window-open', pattern: /\bwindow\s*\.\s*open\s*\(/, reason: 'ouverture de fenêtre : canal d\'exfiltration non couvert par la CSP' },
];

/** @type {ReadonlyArray<{ id: string, pattern: RegExp, reason: string }>} */
export const HTML_RULES = [
  { id: 'inline-script', pattern: /<script(?![^>]*\bsrc\s*=)[^>]*>/i, reason: 'script inline (bloqué par la CSP)' },
  { id: 'inline-handler', pattern: /<[a-z][^>]*\son[a-z]+\s*=/i, reason: 'gestionnaire d\'événement inline' },
  { id: 'inline-style-attr', pattern: /<[a-z][^>]*\sstyle\s*=/i, reason: 'attribut style inline (bloqué par la CSP)' },
  { id: 'inline-style-tag', pattern: /<style[\s>]/i, reason: 'balise style inline (bloquée par la CSP)' },
];

const SOURCE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.mjs', '.cjs']);

/**
 * @param {string} text
 * @param {'source' | 'html'} kind
 * @returns {Array<{ line: number, id: string, reason: string, excerpt: string }>}
 */
export function scanText(text, kind) {
  const rules = kind === 'html' ? HTML_RULES : SOURCE_RULES;
  const findings = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((content, index) => {
    for (const rule of rules) {
      const match = rule.pattern.exec(content);
      if (match) {
        findings.push({ line: index + 1, id: rule.id, reason: rule.reason, excerpt: excerptAround(content, match.index) });
      }
    }
  });
  return findings;
}

const EXCERPT_RADIUS = 60;

/**
 * Extrait borné autour de la correspondance : une ligne de bundle minifié
 * fait plusieurs dizaines de Ko et rendrait les logs CI illisibles.
 * @param {string} content @param {number} at @returns {string}
 */
export function excerptAround(content, at) {
  const trimmed = content.trim();
  if (trimmed.length <= EXCERPT_RADIUS * 2) return trimmed;
  const start = Math.max(0, at - EXCERPT_RADIUS);
  const end = Math.min(content.length, at + EXCERPT_RADIUS);
  return `${start > 0 ? '…' : ''}${content.slice(start, end).trim()}${end < content.length ? '…' : ''}`;
}

/** @param {string} path @returns {string[]} */
function collectFiles(path) {
  const stats = statSync(path);
  if (stats.isFile()) return [path];
  return readdirSync(path).flatMap((entry) =>
    entry === 'node_modules' || entry.startsWith('.') ? [] : collectFiles(join(path, entry)),
  );
}

function main(targets) {
  if (targets.length === 0) {
    console.error('Usage : node scripts/check-unsafe-sinks.mjs <fichier|dossier>...');
    return 2;
  }
  let total = 0;
  for (const file of targets.flatMap(collectFiles)) {
    const ext = extname(file);
    const kind = ext === '.html' ? 'html' : SOURCE_EXTENSIONS.has(ext) ? 'source' : null;
    if (kind === null) continue;
    for (const f of scanText(readFileSync(file, 'utf8'), kind)) {
      total += 1;
      console.error(`${relative(process.cwd(), file)}:${f.line}  [${f.id}] ${f.reason}\n    ${f.excerpt}`);
    }
  }
  if (total > 0) {
    console.error(`\n${total} motif(s) interdit(s) détecté(s). DOM : h()/setText() (src/lib/dom.ts) ; réseau : aucun (CLAUDE.md, invariant 1).`);
    return 1;
  }
  console.log(`OK : aucun sink DOM ni canal réseau sortant détecté (${targets.join(', ')}).`);
  return 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
