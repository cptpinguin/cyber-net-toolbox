import { copyButton, field, messageList, replaceContent, textInput } from '../../lib/components';
import { h } from '../../lib/dom';
import { computeSubnet, formatIPv4, parseCidrInput, splitBinary, type SubnetInfo } from './cidr';

const NUMBER = new Intl.NumberFormat('fr-FR');
const INITIAL = '192.168.1.10/24';

interface Row {
  readonly label: string;
  readonly value: string;
  readonly copyable?: boolean;
}

function rows(s: SubnetInfo): Row[] {
  const noBroadcast = s.prefix === 32 ? 'aucun (/32 : route hôte)' : 'aucun (/31 : lien point à point, RFC 3021)';
  return [
    { label: 'Réseau CIDR', value: `${formatIPv4(s.network)}/${s.prefix}` },
    { label: 'Adresse réseau', value: formatIPv4(s.network) },
    { label: 'Broadcast', value: s.broadcast === null ? noBroadcast : formatIPv4(s.broadcast), copyable: s.broadcast !== null },
    { label: 'Première adresse utilisable', value: formatIPv4(s.firstHost) },
    { label: 'Dernière adresse utilisable', value: formatIPv4(s.lastHost) },
    { label: 'Plage utilisable', value: `${formatIPv4(s.firstHost)} - ${formatIPv4(s.lastHost)}` },
    { label: 'Hôtes utilisables', value: NUMBER.format(s.usableHosts), copyable: false },
    { label: 'Total d\'adresses', value: NUMBER.format(s.totalAddresses), copyable: false },
    { label: 'Masque', value: `${formatIPv4(s.mask)} (/${s.prefix})` },
    { label: 'Masque inverse (wildcard)', value: formatIPv4(s.wildcard) },
  ];
}

function summaryText(s: SubnetInfo): string {
  const lines = rows(s).map((r) => `${r.label.padEnd(28)} ${r.value}`);
  lines.push(`${'Classe historique'.padEnd(28)} ${s.ipClass}`);
  lines.push(`${'Portée'.padEnd(28)} ${s.scope.label}${s.scope.reference ? ` (${s.scope.reference})` : ''}`);
  return lines.join('\n');
}

function resultTable(s: SubnetInfo): HTMLTableElement {
  return h('table', { attrs: { class: 'result-table' } },
    h('caption', { attrs: { class: 'visually-hidden' } }, 'Résultats du calcul de sous-réseau'),
    h('tbody', null,
      rows(s).map((row) => h('tr', null,
        h('th', { attrs: { scope: 'row' } }, row.label),
        h('td', { attrs: { class: 'mono' } }, row.value),
        h('td', { attrs: { class: 'cell-action' } },
          row.copyable === false ? null : copyButton(() => row.value, 'Copier', `Copier : ${row.label}`)),
      )),
      h('tr', null,
        h('th', { attrs: { scope: 'row' } }, 'Classe historique'),
        h('td', null, `Classe ${s.ipClass}`, h('span', { attrs: { class: 'muted small' } }, ' (notion obsolète depuis CIDR, RFC 4632)')),
        h('td', null),
      ),
      h('tr', null,
        h('th', { attrs: { scope: 'row' } }, 'Portée de l\'adresse'),
        h('td', null,
          h('span', { attrs: { class: `badge badge-${s.scope.kind}` } }, s.scope.label),
          s.scope.reference ? h('span', { attrs: { class: 'muted small' } }, ` ${s.scope.reference}`) : null,
        ),
        h('td', null),
      ),
    ),
  );
}

function binaryTable(s: SubnetInfo): HTMLElement {
  const line = (label: string, value: number) => {
    const { network, host } = splitBinary(value, s.prefix);
    return h('tr', null,
      h('th', { attrs: { scope: 'row' } }, label),
      h('td', { attrs: { class: 'mono bits' } },
        h('span', { attrs: { class: 'bits-network' } }, network),
        h('span', { attrs: { class: 'bits-host' } }, host),
      ),
    );
  };
  return h('section', { attrs: { class: 'section' } },
    h('h2', { attrs: { class: 'section-title' } }, 'Représentation binaire'),
    h('p', { attrs: { class: 'legend small' } },
      h('span', { attrs: { class: 'bits-network' } }, `bits réseau (${s.prefix})`),
      ' · ',
      h('span', { attrs: { class: 'bits-host' } }, `bits hôte (${32 - s.prefix})`),
    ),
    h('table', { attrs: { class: 'result-table binary-table' } },
      h('tbody', null,
        line('Adresse', s.address),
        line('Masque', s.mask),
        line('Wildcard', s.wildcard),
        line('Réseau', s.network),
        s.broadcast === null ? null : line('Broadcast', s.broadcast),
      ),
    ),
  );
}

export function mountCidr(container: HTMLElement): void {
  const input = textInput({
    id: 'cidr-input',
    value: INITIAL,
    placeholder: '192.168.1.10/24 ou 192.168.1.10 255.255.255.0',
    describedBy: 'cidr-input-hint',
  });
  const results = h('div', { attrs: { class: 'results', 'aria-live': 'polite' } });
  let summary = '';

  const update = (): void => {
    const parsed = parseCidrInput(input.value);
    if (!parsed.ok) {
      input.setAttribute('aria-invalid', 'true');
      replaceContent(results, messageList('error', [parsed.error]));
      return;
    }
    input.removeAttribute('aria-invalid');
    const subnet = computeSubnet(parsed.value.address, parsed.value.prefix);
    summary = summaryText(subnet);
    replaceContent(results,
      subnet.hostBitsSet
        ? messageList('warning', [`L'adresse saisie n'est pas l'adresse réseau : le réseau est ${formatIPv4(subnet.network)}/${subnet.prefix}.`])
        : null,
      h('div', { attrs: { class: 'toolbar' } }, copyButton(() => summary, 'Copier le résumé')),
      resultTable(subnet),
      binaryTable(subnet),
    );
  };

  input.addEventListener('input', update);
  container.append(
    h('div', { attrs: { class: 'form-grid form-grid-single' } },
      field('cidr-input', 'Adresse IPv4 et masque', input,
        'Formats acceptés : 10.0.0.1/8, 10.0.0.1 255.0.0.0, 10.0.0.1/255.0.0.0. Le calcul est instantané.'),
    ),
    results,
  );
  update();
}
