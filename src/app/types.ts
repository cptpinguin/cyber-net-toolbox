export type ToolId = 'cidr' | 'jwt' | 'firewall' | 'encoding' | 'headers' | 'docs';

/** Fonction de nettoyage optionnelle appelée quand on quitte l'outil. */
export type Teardown = () => void;

export interface ToolDefinition {
  readonly id: ToolId;
  /** Titre complet affiché en en-tête de l'outil. */
  readonly title: string;
  /** Libellé court de la navigation latérale. */
  readonly navLabel: string;
  /** Résumé d'une ligne sous le titre. */
  readonly summary: string;
  /** Monte l'interface de l'outil dans `container` (déjà vide). */
  readonly mount: (container: HTMLElement) => Teardown | void;
}
