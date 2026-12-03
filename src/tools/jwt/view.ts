import {
  codeBlock, field, findingList, messageList, replaceContent, textArea,
} from '../../lib/components';
import { bytesToBase64Url, utf8Encode } from '../../lib/bytes';
import { h } from '../../lib/dom';
import { formatAbsolute, formatIsoUtc, formatRelative } from '../../lib/time';
import type { Teardown } from '../../app/types';
import { inspectJwt, type JwtInspection, type TimeClaimName, type TokenStatus } from './jwt';

const REFRESH_MS = 30_000;

const STATUS: Readonly<Record<TokenStatus, { label: string; tone: string }>> = {
  valid: { label: 'Dans sa période de validité', tone: 'ok' },
  expired: { label: 'Expiré', tone: 'danger' },
  'not-yet-valid': { label: 'Pas encore valide (nbf)', tone: 'warning' },
  'no-expiry': { label: 'Sans expiration', tone: 'warning' },
  unknown: { label: 'Validité non déterminable', tone: 'info' },
};

const CLAIM_LABEL: Readonly<Record<TimeClaimName, string>> = {
  exp: 'exp (expiration)',
  nbf: 'nbf (pas avant)',
  iat: 'iat (émis le)',
};

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

/**
 * Jeton de démonstration généré localement : la signature est faite
 * d'octets aléatoires (crypto.getRandomValues), elle ne vaut rien.
 */
function demoToken(): string {
  const now = nowSeconds();
  const seg = (value: unknown) => bytesToBase64Url(utf8Encode(JSON.stringify(value)));
  const signature = crypto.getRandomValues(new Uint8Array(32));
  return [
    seg({ alg: 'HS256', typ: 'JWT', kid: 'demo-2026' }),
    seg({ iss: 'https://auth.exemple.fr', sub: 'admin', aud: 'api.exemple.fr', role: 'administrateur', iat: now - 600, exp: now + 3000 }),
    bytesToBase64Url(signature),
  ].join('.');
}

function datesTable(result: JwtInspection, now: number): HTMLElement | null {
  if (result.timeClaims.length === 0) return null;
  // Conteneur défilant : une table plus large que le panneau (mode scindé) défile seule.
  return h('div', { attrs: { class: 'table-scroll', role: 'region', 'aria-label': 'Dates du jeton', tabindex: 0 } }, h('table', { attrs: { class: 'result-table' } },
    h('thead', null, h('tr', null,
      h('th', { attrs: { scope: 'col' } }, 'Claim'),
      h('th', { attrs: { scope: 'col' } }, 'Date locale'),
      h('th', { attrs: { scope: 'col' } }, 'UTC (ISO 8601)'),
      h('th', { attrs: { scope: 'col' } }, 'Relatif'),
    )),
    h('tbody', null, result.timeClaims.map((claim) => h('tr', null,
      h('th', { attrs: { scope: 'row' } }, CLAIM_LABEL[claim.name], h('br', null), h('code', { attrs: { class: 'muted small' } }, claim.seconds)),
      h('td', null, formatAbsolute(claim.seconds) ?? 'hors plage'),
      h('td', { attrs: { class: 'mono small' } }, formatIsoUtc(claim.seconds) ?? 'hors plage'),
      h('td', null, formatRelative(claim.seconds, now)),
    ))),
  ));
}

export function mountJwt(container: HTMLElement): Teardown {
  const input = textArea({
    id: 'jwt-input',
    rows: 5,
    value: demoToken(),
    placeholder: 'eyJhbGciOi... (le préfixe "Bearer " est accepté)',
    describedBy: 'jwt-input-hint',
  });
  const results = h('div', { attrs: { class: 'results', 'aria-live': 'polite' } });
  const headerBlock = codeBlock('En-tête (header)');
  const payloadBlock = codeBlock('Contenu (payload)');

  const update = (): void => {
    const now = nowSeconds();
    const parsed = inspectJwt(input.value, now);
    if (!parsed.ok) {
      input.setAttribute('aria-invalid', 'true');
      replaceContent(results, messageList('error', [parsed.error]));
      return;
    }
    input.removeAttribute('aria-invalid');
    const r = parsed.value;
    const status = STATUS[r.status];
    headerBlock.set(r.headerJson);
    payloadBlock.set(r.payloadText ?? '(chiffré : JWE)');
    replaceContent(results,
      h('p', { attrs: { class: 'notice' } },
        h('strong', null, 'Signature non vérifiée. '),
        'Ce décodage ne prouve ni l\'authenticité ni l\'intégrité du jeton : seule la vérification avec la clé, côté serveur, le permet.',
      ),
      h('div', { attrs: { class: 'summary' } },
        h('span', { attrs: { class: `badge badge-${status.tone} badge-lg` } }, status.label),
        h('span', { attrs: { class: 'muted small' } },
          `${r.kind} · alg ${r.alg ?? 'absent'}`,
          r.signatureLength === null ? '' : ` · signature ${r.signatureLength} octets`,
        ),
      ),
      findingList(r.findings),
      h('div', { attrs: { class: 'split' } }, headerBlock.element, payloadBlock.element),
      datesTable(r, now),
    );
  };

  const example = h('button', { attrs: { type: 'button', class: 'btn' } }, 'Nouvel exemple');
  example.addEventListener('click', () => { input.value = demoToken(); update(); });
  const reset = h('button', { attrs: { type: 'button', class: 'btn' } }, 'Effacer');
  reset.addEventListener('click', () => { input.value = ''; update(); input.focus(); });

  input.addEventListener('input', update);
  container.append(
    h('div', { attrs: { class: 'form-grid form-grid-wide' } },
      field('jwt-input', 'Jeton JWT', input,
        'Décodé localement. Évitez tout de même de coller un jeton de production encore valide sur un poste non maîtrisé.'),
    ),
    h('div', { attrs: { class: 'toolbar toolbar-start' } }, example, reset),
    results,
  );
  update();
  // Le statut (expiré / valide) dépend de l'heure : rafraîchissement périodique.
  const timer = window.setInterval(update, REFRESH_MS);
  return () => window.clearInterval(timer);
}
