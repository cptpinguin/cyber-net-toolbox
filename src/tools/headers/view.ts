import {
  checkbox, codeBlock, copyButton, field, findingList, messageList, readSelect, replaceContent, selectInput, textArea, textInput,
  type SelectOption,
} from '../../lib/components';
import { h } from '../../lib/dom';
import { SEVERITY_LABEL, SEVERITY_ORDER } from '../../lib/findings';
import { analyzeHeaders, parseRawHeaders, type HeaderFinding } from './analyzer';
import { PROFILES, generateHeaders, type AppProfile } from './generator';

const PROFILE_OPTIONS: readonly SelectOption<AppProfile>[] = [
  { value: 'static', label: 'Site statique' },
  { value: 'spa', label: 'Application monopage (SPA)' },
  { value: 'api', label: 'API JSON' },
];

const CURL_COMMAND = 'curl -sIL https://votre-site.exemple';

const SAMPLE = `HTTP/1.1 200 OK
Server: Apache/2.4.41 (Ubuntu)
X-Powered-By: PHP/7.4.3
Content-Type: text/html; charset=UTF-8
Set-Cookie: PHPSESSID=valeur-masquee; path=/
X-XSS-Protection: 1; mode=block
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline' https:`;

function mountGenerator(): HTMLElement {
  const profile = selectInput('hdr-profile', PROFILE_OPTIONS, 'spa');
  const origins = textInput({ id: 'hdr-origins', value: 'https://api.exemple.fr', placeholder: 'https://api.exemple.fr wss://ws.exemple.fr', describedBy: 'hdr-origins-hint' });
  const originsField = field('hdr-origins', 'Origines autorisées (connect-src)', origins, 'HTTPS ou WSS uniquement, sans chemin ni joker. Séparées par des espaces ou des virgules.');
  const preload = checkbox('hdr-preload', 'HSTS preload', false, 'Engagement difficile à annuler.');
  const trusted = checkbox('hdr-tt', 'Imposer Trusted Types', false, 'Recommandé si le code n\'utilise aucun sink HTML.');
  const messages = h('div', { attrs: { 'aria-live': 'polite' } });
  const vercelBlock = codeBlock('vercel.json');
  const nginxBlock = codeBlock('Nginx (bloc server HTTPS)');
  const outputs = h('div', { attrs: { class: 'outputs' } }, vercelBlock.element, nginxBlock.element);

  const update = (): void => {
    const current = readSelect(profile, PROFILES, 'spa');
    originsField.hidden = current !== 'spa';
    trusted.element.hidden = current === 'api';
    const result = generateHeaders({
      profile: current,
      connectOrigins: origins.value,
      hstsPreload: preload.input.checked,
      trustedTypes: trusted.input.checked,
    });
    if (!result.ok) {
      outputs.hidden = true;
      origins.setAttribute('aria-invalid', 'true');
      replaceContent(messages, messageList('error', [result.error]));
      return;
    }
    origins.removeAttribute('aria-invalid');
    outputs.hidden = false;
    vercelBlock.set(result.value.vercel);
    nginxBlock.set(result.value.nginx);
    replaceContent(messages, messageList('info', result.value.notes));
  };

  const form = h('div', { attrs: { class: 'form-grid' } },
    field('hdr-profile', 'Profil d\'application', profile),
    originsField,
    preload.element,
    trusted.element,
  );
  form.addEventListener('input', update);
  update();

  return h('section', { attrs: { class: 'section section-first' } },
    h('h2', { attrs: { class: 'section-title' } }, 'Générateur'),
    form,
    messages,
    outputs,
  );
}

function summary(findings: readonly HeaderFinding[]): HTMLElement {
  return h('div', { attrs: { class: 'summary' } },
    SEVERITY_ORDER.map((severity) => {
      const count = findings.filter((f) => f.severity === severity).length;
      return h('span', { attrs: { class: `badge badge-${severity} badge-lg` } }, `${SEVERITY_LABEL[severity]} : ${count}`);
    }),
  );
}

function mountAnalyzer(): HTMLElement {
  const input = textArea({ id: 'hdr-raw', rows: 10, value: SAMPLE, placeholder: 'HTTP/2 200\nstrict-transport-security: max-age=63072000\n…', describedBy: 'hdr-raw-hint' });
  const results = h('div', { attrs: { class: 'results', 'aria-live': 'polite' } });

  const update = (): void => {
    const parsed = parseRawHeaders(input.value);
    if (!parsed.ok) {
      replaceContent(results, messageList('error', [parsed.error]));
      return;
    }
    const findings = analyzeHeaders(parsed.value);
    const context: string[] = [];
    if (parsed.value.statusLine) context.push(`Réponse analysée : ${parsed.value.statusLine}`);
    if (parsed.value.responseCount > 1) context.push(`${parsed.value.responseCount} réponses détectées (redirections) : seule la dernière est analysée.`);
    if (parsed.value.ignoredLines > 0) context.push(`${parsed.value.ignoredLines} ligne(s) ignorée(s) car non conformes au format « Nom: valeur ».`);
    replaceContent(results,
      summary(findings),
      messageList('info', context),
      findingList(findings, (f) => (f as HeaderFinding).header),
    );
  };
  input.addEventListener('input', update);
  update();

  return h('section', { attrs: { class: 'section' } },
    h('h2', { attrs: { class: 'section-title' } }, 'Analyseur'),
    h('p', { attrs: { class: 'muted small' } },
      'Aucune requête n\'est émise depuis cette page (connect-src \'none\') : récupérez les en-têtes depuis votre terminal, puis collez la sortie ci-dessous. '
      + 'Les valeurs des cookies ne sont jamais affichées.',
    ),
    h('div', { attrs: { class: 'inline-command' } }, h('code', null, CURL_COMMAND), copyButton(() => CURL_COMMAND, 'Copier', 'Copier la commande curl')),
    h('div', { attrs: { class: 'form-grid form-grid-wide' } },
      field('hdr-raw', 'En-têtes de réponse bruts', input, '-I : requête HEAD (en-têtes seuls) · -s : sans barre de progression · -L : suit les redirections. Exemple volontairement mal configuré pré-rempli.'),
    ),
    results,
  );
}

export function mountHeaders(container: HTMLElement): void {
  container.append(mountGenerator(), mountAnalyzer());
}
