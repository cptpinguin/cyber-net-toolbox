import {
  codeBlock, field, messageList, readSelect, replaceContent, selectInput, textInput, type SelectOption,
} from '../../lib/components';
import { h } from '../../lib/dom';
import {
  ACTIONS, NFT_BASELINE, PROTOCOLS, UFW_BASELINE, generateRules, type FirewallAction, type FirewallProtocol,
} from './firewall';

const ACTION_OPTIONS: readonly SelectOption<FirewallAction>[] = [
  { value: 'allow', label: 'Autoriser (accept)' },
  { value: 'deny', label: 'Bloquer (drop)' },
  { value: 'reject', label: 'Refuser (reject)' },
];

const PROTOCOL_OPTIONS: readonly SelectOption<FirewallProtocol>[] = [
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'tcp-udp', label: 'TCP + UDP' },
  { value: 'any', label: 'Tous (sans port)' },
];

const BEST_PRACTICES: readonly string[] = [
  'Politique par défaut : refuser le trafic entrant (deny incoming / policy drop), autoriser le sortant.',
  'Autoriser SSH AVANT d\'activer le pare-feu, et garder une session ouverte pendant les tests : une erreur coupe l\'accès distant.',
  'Restreindre les services d\'administration (SSH, RDP, bases de données) à un réseau de confiance ou à un VPN.',
  'drop ne répond rien (furtif, mais les clients légitimes attendent un délai d\'expiration) ; reject répond immédiatement.',
  'Ne pas mélanger ufw et des règles nftables écrites à la main sur un même hôte : ufw pilote nftables via iptables-nft, et un blocage dans l\'une des deux tables l\'emporte.',
  'Vérifier un fichier nftables avec « sudo nft -c -f /etc/nftables.conf » avant de l\'appliquer, et rendre la configuration persistante (systemctl enable nftables).',
];

export function mountFirewall(container: HTMLElement): void {
  const action = selectInput('fw-action', ACTION_OPTIONS, 'allow');
  const protocol = selectInput('fw-protocol', PROTOCOL_OPTIONS, 'tcp');
  const ports = textInput({ id: 'fw-ports', value: '22', placeholder: '22 ou 80,443 ou 8000-8100', describedBy: 'fw-ports-hint' });
  const source = textInput({ id: 'fw-source', value: '192.168.1.0/24', placeholder: 'vide = toute source', describedBy: 'fw-source-hint' });
  const comment = textInput({ id: 'fw-comment', value: 'SSH admin', placeholder: 'optionnel', describedBy: 'fw-comment-hint' });

  const ufwBlock = codeBlock('ufw');
  const nftCommandBlock = codeBlock('nftables : commande (ajout à chaud)');
  const nftRuleBlock = codeBlock('nftables : règle pour /etc/nftables.conf (chain input)');
  const messages = h('div', { attrs: { 'aria-live': 'polite' } });
  const outputs = h('div', { attrs: { class: 'outputs' } }, ufwBlock.element, nftCommandBlock.element, nftRuleBlock.element);

  const update = (): void => {
    const result = generateRules({
      action: readSelect(action, ACTIONS, 'allow'),
      protocol: readSelect(protocol, PROTOCOLS, 'tcp'),
      ports: ports.value,
      source: source.value,
      comment: comment.value,
    });
    if (!result.ok) {
      outputs.hidden = true;
      replaceContent(messages, messageList('error', result.error.split('\n')));
      return;
    }
    outputs.hidden = false;
    ufwBlock.set(result.value.ufw.join('\n'));
    nftCommandBlock.set(result.value.nftCommands.join('\n'));
    nftRuleBlock.set(result.value.nftRules.join('\n'));
    replaceContent(messages, messageList('warning', result.value.warnings));
  };

  const ufwBaseline = codeBlock('Socle ufw recommandé', UFW_BASELINE);
  const nftBaseline = codeBlock('Socle /etc/nftables.conf recommandé', NFT_BASELINE);

  const form = h('div', { attrs: { class: 'form-grid' } },
    field('fw-action', 'Action', action),
    field('fw-protocol', 'Protocole', protocol),
    field('fw-ports', 'Port(s) de destination', ports, 'Port, liste ou plage. Vide si la règle porte sur une source entière.'),
    field('fw-source', 'Source (optionnelle)', source, 'Adresse IPv4 ou réseau CIDR. Vide = toute source.'),
    field('fw-comment', 'Commentaire (optionnel)', comment, 'Lettres, chiffres, espace et _ . , : ( ) # + @ / - (64 max).'),
  );
  form.addEventListener('input', update);

  container.append(
    form,
    messages,
    outputs,
    h('section', { attrs: { class: 'section' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Bonnes pratiques'),
      h('ul', { attrs: { class: 'practices' } }, BEST_PRACTICES.map((p) => h('li', null, p))),
      ufwBaseline.element,
      nftBaseline.element,
    ),
  );
  update();
}
