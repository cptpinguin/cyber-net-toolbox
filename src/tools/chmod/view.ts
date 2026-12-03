import {
  checkbox, codeBlock, field, findingList, messageList, replaceContent, textInput,
} from '../../lib/components';
import { h } from '../../lib/dom';
import {
  PERMS, SPECIALS, WHO, analyzeMode, analyzeUmask, applyUmask, chmodCommands, hasBit, parseOctal, parseSymbolic,
  parseUmask, permBit, specialBit, toOctal, toSymbolic, withBit, type Perm, type Special, type Who,
} from './chmod';

const WHO_LABEL: Readonly<Record<Who, string>> = { u: 'Propriétaire (u)', g: 'Groupe (g)', o: 'Autres (o)' };
const PERM_LABEL: Readonly<Record<Perm, string>> = { r: 'Lecture (r)', w: 'Écriture (w)', x: 'Exécution (x)' };
const SPECIAL_LABEL: Readonly<Record<Special, { label: string; hint: string }>> = {
  suid: { label: 'SUID (4000)', hint: 'Un exécutable s\'exécute avec les droits de son propriétaire (ex. passwd).' },
  sgid: { label: 'SGID (2000)', hint: 'Exécutable : droits du groupe. Répertoire : les nouveaux fichiers héritent du groupe.' },
  sticky: { label: 'Sticky bit (1000)', hint: 'Répertoire partagé : seul le propriétaire d\'un fichier peut le supprimer (ex. /tmp).' },
};
const INITIAL_MODE = 0o755;

export function mountChmod(container: HTMLElement): void {
  let mode = INITIAL_MODE;

  /* Grille de cases à cocher -------------------------------------- */
  const boxes = new Map<number, HTMLInputElement>();
  const grid = h('table', { attrs: { class: 'result-table chmod-grid' } },
    h('caption', { attrs: { class: 'visually-hidden' } }, 'Droits par catégorie d\'utilisateurs'),
    h('thead', null, h('tr', null,
      h('th', { attrs: { scope: 'col' } }, h('span', { attrs: { class: 'visually-hidden' } }, 'Catégorie')),
      PERMS.map((perm) => h('th', { attrs: { scope: 'col' } }, PERM_LABEL[perm])),
      h('th', { attrs: { scope: 'col' } }, 'Chiffre'),
    )),
    h('tbody', null, WHO.map((who) => {
      const digit = h('td', { attrs: { class: 'mono chmod-digit', 'data-who': who } }, '0');
      return h('tr', null,
        h('th', { attrs: { scope: 'row' } }, WHO_LABEL[who]),
        PERMS.map((perm) => {
          const bit = permBit(who, perm);
          const input = h('input', {
            attrs: { type: 'checkbox', id: `chmod-${who}-${perm}`, class: 'checkbox', 'aria-label': `${WHO_LABEL[who]} : ${PERM_LABEL[perm]}` },
          });
          boxes.set(bit, input);
          return h('td', { attrs: { class: 'chmod-cell' } }, input);
        }),
        digit,
      );
    })),
  );
  const digits = [...grid.querySelectorAll<HTMLElement>('.chmod-digit')];

  const specials = SPECIALS.map((special) => {
    const box = checkbox(`chmod-${special}`, SPECIAL_LABEL[special].label, false, SPECIAL_LABEL[special].hint);
    boxes.set(specialBit(special), box.input);
    return box.element;
  });

  /* Notations ------------------------------------------------------ */
  const octal = textInput({ id: 'chmod-octal', placeholder: '755 ou 4755', describedBy: 'chmod-octal-hint' });
  const symbolic = textInput({ id: 'chmod-symbolic', placeholder: 'rwxr-xr-x ou -rwsr-xr-x', describedBy: 'chmod-symbolic-hint' });
  const notationErrors = h('div', { attrs: { 'aria-live': 'polite' } });

  /* Commandes et analyse ------------------------------------------- */
  const path = textInput({ id: 'chmod-path', value: '/srv/app/deploy.sh', placeholder: '/chemin/vers/fichier', describedBy: 'chmod-path-hint' });
  const recursive = checkbox('chmod-recursive', 'Récursif (-R)', false, 'Applique le mode à tout le contenu d\'un répertoire : fichiers ET sous-répertoires reçoivent le même mode.');
  const octalCmd = codeBlock('Commande chmod (octale)');
  const symbolicCmd = codeBlock('Commande chmod (symbolique)');
  const verifyCmd = codeBlock('Vérification (stat)');
  const commandArea = h('div', { attrs: { 'aria-live': 'polite' } });
  const commandOutputs = h('div', { attrs: { class: 'outputs' } }, octalCmd.element, symbolicCmd.element, verifyCmd.element);
  const analysis = h('div', { attrs: { 'aria-live': 'polite' } });

  const renderCommands = (): void => {
    const cmds = chmodCommands(mode, path.value, recursive.input.checked);
    if (!cmds.ok) {
      path.setAttribute('aria-invalid', 'true');
      commandOutputs.hidden = true;
      replaceContent(commandArea, messageList('error', [cmds.error]));
      return;
    }
    path.removeAttribute('aria-invalid');
    commandOutputs.hidden = false;
    octalCmd.set(cmds.value.octal);
    symbolicCmd.set(cmds.value.symbolic);
    verifyCmd.set(cmds.value.verify);
    replaceContent(commandArea, recursive.input.checked
      ? messageList('warning', ['Avec -R, les fichiers reçoivent aussi le bit x des répertoires. Pour distinguer les deux : find CHEMIN -type d -exec chmod 755 {} + puis find CHEMIN -type f -exec chmod 644 {} +, ou la lettre X majuscule en notation symbolique (chmod -R u=rwX,g=rX,o= CHEMIN).'])
      : null);
  };

  /** Propage le mode courant vers toutes les vues, sauf celle en cours de saisie. */
  const render = (source: 'grid' | 'octal' | 'symbolic'): void => {
    for (const [bit, input] of boxes) input.checked = hasBit(mode, bit);
    WHO.forEach((who, i) => {
      const value = PERMS.reduce((acc, perm) => acc + (hasBit(mode, permBit(who, perm)) ? { r: 4, w: 2, x: 1 }[perm] : 0), 0);
      digits[i]!.textContent = String(value);
    });
    if (source !== 'octal') {
      octal.value = toOctal(mode);
      octal.removeAttribute('aria-invalid');
    }
    if (source !== 'symbolic') {
      symbolic.value = toSymbolic(mode);
      symbolic.removeAttribute('aria-invalid');
    }
    replaceContent(notationErrors);
    renderCommands();
    replaceContent(analysis, findingList(analyzeMode(mode)));
  };

  for (const [bit, input] of boxes) {
    input.addEventListener('change', () => {
      mode = withBit(mode, bit, input.checked);
      render('grid');
    });
  }
  const fromText = (input: HTMLInputElement, parse: (text: string) => { ok: true; value: number } | { ok: false; error: string }, source: 'octal' | 'symbolic') => {
    input.addEventListener('input', () => {
      const parsed = parse(input.value);
      if (!parsed.ok) {
        input.setAttribute('aria-invalid', 'true');
        replaceContent(notationErrors, messageList('error', [parsed.error]));
        return;
      }
      input.removeAttribute('aria-invalid');
      mode = parsed.value;
      render(source);
    });
  };
  fromText(octal, parseOctal, 'octal');
  fromText(symbolic, parseSymbolic, 'symbolic');
  path.addEventListener('input', renderCommands);
  recursive.input.addEventListener('change', renderCommands);

  /* umask ---------------------------------------------------------- */
  const umask = textInput({ id: 'chmod-umask', value: '0022', placeholder: '0022', describedBy: 'chmod-umask-hint' });
  const umaskResults = h('div', { attrs: { 'aria-live': 'polite' } });
  const renderUmask = (): void => {
    const parsed = parseUmask(umask.value);
    if (!parsed.ok) {
      umask.setAttribute('aria-invalid', 'true');
      replaceContent(umaskResults, messageList('error', [parsed.error]));
      return;
    }
    umask.removeAttribute('aria-invalid');
    const r = applyUmask(parsed.value);
    replaceContent(umaskResults,
      h('table', { attrs: { class: 'result-table' } },
        h('caption', { attrs: { class: 'visually-hidden' } }, 'Modes par défaut avec ce umask'),
        h('tbody', null,
          h('tr', null,
            h('th', { attrs: { scope: 'row' } }, 'Nouveau fichier (0666 ET NON umask)'),
            h('td', { attrs: { class: 'mono' } }, `${toOctal(r.file)}  -${toSymbolic(r.file)}`),
          ),
          h('tr', null,
            h('th', { attrs: { scope: 'row' } }, 'Nouveau répertoire (0777 ET NON umask)'),
            h('td', { attrs: { class: 'mono' } }, `${toOctal(r.directory)}  d${toSymbolic(r.directory)}`),
          ),
        ),
      ),
      r.naiveFile === null ? null : messageList('info', [
        `La soustraction « 666 − umask » donnerait ${toOctal(r.naiveFile)}, ce qui est faux : le umask RETIRE des bits (ET NON), il ne soustrait pas. Un bit x absent de 666 ne peut pas être retiré une seconde fois.`,
      ]),
      findingList(analyzeUmask(parsed.value)),
    );
  };
  umask.addEventListener('input', renderUmask);

  container.append(
    h('section', { attrs: { class: 'section section-first' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Droits'),
      h('div', { attrs: { class: 'chmod-layout' } },
        grid,
        h('div', { attrs: { class: 'chmod-specials' } }, h('p', { attrs: { class: 'field-label' } }, 'Bits spéciaux'), specials),
      ),
    ),
    h('section', { attrs: { class: 'section' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Notations'),
      h('div', { attrs: { class: 'form-grid' } },
        field('chmod-octal', 'Notation octale', octal, '3 ou 4 chiffres de 0 à 7 ; le premier des 4 porte les bits spéciaux.'),
        field('chmod-symbolic', 'Notation symbolique', symbolic, 'Telle qu\'affichée par ls -l : 9 caractères, ou 10 avec le type en tête.'),
      ),
      notationErrors,
    ),
    h('section', { attrs: { class: 'section' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Commandes'),
      h('div', { attrs: { class: 'form-grid' } },
        field('chmod-path', 'Chemin cible', path, 'Chemin sans espace ni caractère spécial du shell ; « -- » protège des noms commençant par un tiret.'),
        recursive.element,
      ),
      commandArea,
      commandOutputs,
    ),
    h('section', { attrs: { class: 'section' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Analyse de sécurité'),
      analysis,
    ),
    h('section', { attrs: { class: 'section' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Calculateur umask'),
      h('div', { attrs: { class: 'form-grid form-grid-single' } },
        field('chmod-umask', 'umask', umask, 'Valeur affichée par la commande umask (souvent 0022, ou 0027 sur un serveur durci).'),
      ),
      umaskResults,
    ),
  );
  render('grid');
  renderUmask();
}
