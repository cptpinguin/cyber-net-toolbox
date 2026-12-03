/**
 * Aide contextuelle (décision D2-B) : l'intention « ouvrir l'aide de tel
 * outil » est conservée EN MÉMOIRE puis consommée au montage de la vue
 * documentation. L'URL reste exactement « #/docs » (ou celle de l'outil
 * principal en mode scindé) : le fragment ne contient toujours qu'un
 * identifiant d'outil (invariant 2, test du routeur intact).
 *
 * Le shell décide OÙ la documentation s'affiche : à la place de l'outil en vue
 * simple, dans le panneau opposé en mode scindé (voir placeHelp, layout.ts).
 */
import type { DocumentedTool } from '../../data/model';

let pending: DocumentedTool | null = null;

export function queueToolHelp(tool: DocumentedTool): void {
  pending = tool;
}

/** Renvoie l'outil demandé (une seule fois), ou null pour une ouverture normale. */
export function takePendingHelp(): DocumentedTool | null {
  const tool = pending;
  pending = null;
  return tool;
}
