/**
 * Aide contextuelle (décision D2-B) : l'intention « ouvrir l'aide de tel
 * outil » est conservée EN MÉMOIRE puis consommée au montage de la vue
 * documentation. L'URL reste exactement « #/docs » : le fragment ne contient
 * toujours qu'un identifiant d'outil (invariant 2, test du routeur intact).
 */
import { navigate } from '../../app/router';
import type { DocumentedTool } from '../../data/model';

let pending: DocumentedTool | null = null;

export function requestToolHelp(tool: DocumentedTool): void {
  pending = tool;
  navigate('docs');
}

/** Renvoie l'outil demandé (une seule fois), ou null pour une ouverture normale. */
export function takePendingHelp(): DocumentedTool | null {
  const tool = pending;
  pending = null;
  return tool;
}
