import { h } from '../lib/dom';

/** Vue temporaire affichée tant qu'un module n'est pas implémenté. */
export function placeholder(phase: string) {
  return (container: HTMLElement): void => {
    container.append(
      h('div', { attrs: { class: 'panel panel-muted' } },
        h('p', null, `Module en cours de développement (${phase}).`),
      ),
    );
  };
}
