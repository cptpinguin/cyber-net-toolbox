import {
  checkbox, codeBlock, copyButton, field, messageList, readSelect, replaceContent, selectInput, textInput,
  type SelectOption,
} from '../../lib/components';
import { h } from '../../lib/dom';
import { FILESYSTEMS, LVM_MODES, generateLvm, planToScript, type Filesystem, type LvmMode } from './lvm';

const MODE_OPTIONS: readonly SelectOption<LvmMode>[] = [
  { value: 'create', label: 'Créer un volume' },
  { value: 'extend', label: 'Étendre un volume' },
  { value: 'reduce', label: 'Réduire un volume' },
];
const FS_OPTIONS: readonly SelectOption<Filesystem>[] = [
  { value: 'ext4', label: 'ext4' },
  { value: 'xfs', label: 'XFS' },
];

const SIZE_HINT: Readonly<Record<LvmMode, string>> = {
  create: 'Taille du volume : 10G, 512M, 1.5T, ou 100%FREE pour tout l\'espace libre du VG.',
  extend: 'Quantité AJOUTÉE : +5G s\'écrit 5G ici ; 100%FREE ajoute tout l\'espace libre.',
  reduce: 'Taille FINALE du volume (et non la quantité retirée), toujours exacte : 20G.',
};
const SIZE_DEFAULT: Readonly<Record<LvmMode, string>> = { create: '20G', extend: '5G', reduce: '15G' };

export function mountLvm(container: HTMLElement): void {
  const mode = selectInput('lvm-mode', MODE_OPTIONS, 'create');
  const device = textInput({ id: 'lvm-device', value: '/dev/sdb', placeholder: '/dev/sdb', describedBy: 'lvm-device-hint' });
  const addDevice = checkbox('lvm-add-device', 'Ajouter un nouveau disque', false, 'À cocher si le groupe de volumes n\'a plus assez d\'espace libre (VFree).');
  const vg = textInput({ id: 'lvm-vg', value: 'vg_data', placeholder: 'vg_data', describedBy: 'lvm-vg-hint' });
  const lv = textInput({ id: 'lvm-lv', value: 'lv_srv', placeholder: 'lv_srv', describedBy: 'lvm-lv-hint' });
  const size = textInput({ id: 'lvm-size', value: SIZE_DEFAULT.create, placeholder: '20G', describedBy: 'lvm-size-hint' });
  const fs = selectInput('lvm-fs', FS_OPTIONS, 'ext4');
  const mountPoint = textInput({ id: 'lvm-mount', value: '/srv/data', placeholder: '/srv/data', describedBy: 'lvm-mount-hint' });

  const deviceField = field('lvm-device', 'Disque ou partition (PV)', device, 'Disque vide à intégrer à LVM, sous /dev (vérifiez avec lsblk -f).');
  const sizeField = field('lvm-size', 'Taille', size, SIZE_HINT.create);
  const sizeHint = sizeField.querySelector<HTMLElement>('.field-hint')!;

  const critical = h('div', { attrs: { 'aria-live': 'polite' } });
  const messages = h('div', { attrs: { 'aria-live': 'polite' } });
  const steps = h('div', { attrs: { class: 'outputs' } });
  const checks = codeBlock('Contrôles avant et après (lecture seule)');
  let script = '';
  const results = h('div', null,
    h('section', { attrs: { class: 'section' } },
      h('div', { attrs: { class: 'section-head' } },
        h('h2', { attrs: { class: 'section-title' } }, 'Étapes'),
        copyButton(() => script, 'Copier toutes les étapes'),
      ),
      steps,
    ),
    h('section', { attrs: { class: 'section' } },
      h('h2', { attrs: { class: 'section-title' } }, 'Contrôles'),
      checks.element,
    ),
  );

  let previousMode: LvmMode = 'create';
  const update = (): void => {
    const current = readSelect(mode, LVM_MODES, 'create');
    if (current !== previousMode) {
      // Valeur d'exemple adaptée au sens de la taille dans chaque mode.
      if (size.value === SIZE_DEFAULT[previousMode]) size.value = SIZE_DEFAULT[current];
      previousMode = current;
    }
    sizeHint.textContent = SIZE_HINT[current];
    addDevice.element.hidden = current !== 'extend';
    deviceField.hidden = !(current === 'create' || (current === 'extend' && addDevice.input.checked));
    fs.closest<HTMLElement>('.field')!.hidden = current === 'extend';

    const plan = generateLvm({
      mode: current,
      device: device.value,
      addDevice: addDevice.input.checked,
      vg: vg.value,
      lv: lv.value,
      size: size.value,
      fs: readSelect(fs, FILESYSTEMS, 'ext4'),
      mountPoint: mountPoint.value,
    });
    if (!plan.ok) {
      results.hidden = true;
      replaceContent(critical);
      replaceContent(messages, messageList('error', plan.error.split('\n')));
      return;
    }
    results.hidden = false;
    script = planToScript(plan.value);
    replaceContent(critical, plan.value.critical.length === 0 ? null : h('div', { attrs: { class: 'callout callout-danger', role: 'note' } },
      h('p', { attrs: { class: 'callout-title' } }, 'À lire avant d\'exécuter'),
      h('ul', { attrs: { class: 'callout-text' } }, plan.value.critical.map((c) => h('li', null, c))),
    ));
    replaceContent(messages, messageList('warning', plan.value.warnings));
    replaceContent(steps, plan.value.steps.map((step) => {
      const block = codeBlock(step.title, step.commands.join('\n'));
      return h('div', { attrs: { class: 'lvm-step' } }, block.element, h('p', { attrs: { class: 'field-hint' } }, step.explain));
    }));
    checks.set(plan.value.checks.join('\n'));
  };

  const form = h('div', { attrs: { class: 'form-grid' } },
    field('lvm-mode', 'Opération', mode),
    deviceField,
    addDevice.element,
    field('lvm-vg', 'Groupe de volumes (VG)', vg, 'Nom du VG : lettres, chiffres, + _ . - (sans tiret initial).'),
    field('lvm-lv', 'Volume logique (LV)', lv, 'Nom du LV, mêmes règles ; accessible ensuite sous /dev/VG/LV.'),
    sizeField,
    field('lvm-fs', 'Système de fichiers', fs, 'ext4 se réduit (démonté) ; XFS ne se réduit jamais.'),
    field('lvm-mount', 'Point de montage', mountPoint, 'Répertoire où le volume est (ou sera) accessible.'),
  );
  form.addEventListener('input', update);
  form.addEventListener('change', update);

  container.append(form, critical, messages, results);
  update();
}
