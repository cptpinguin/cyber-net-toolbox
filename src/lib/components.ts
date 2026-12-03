import { copyText } from './clipboard';
import { h } from './dom';

const FEEDBACK_MS = 1500;

/**
 * Bouton "Copier" réutilisable. `getText` est évalué au clic pour copier
 * toujours la valeur courante de la sortie associée.
 */
export function copyButton(getText: () => string, label = 'Copier'): HTMLButtonElement {
  let timer: number | undefined;
  const button = h('button', { attrs: { type: 'button', class: 'btn btn-copy' } }, label);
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
