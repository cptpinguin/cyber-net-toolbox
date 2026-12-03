export type ToolId =
  | 'cidr' | 'firewall' | 'headers'
  | 'chmod' | 'lvm' | 'regex' | 'diff'
  | 'jwt' | 'encoding' | 'ssh' | 'secrets'
  | 'docs';

/** Catégories de la barre latérale, dans l'ordre d'affichage. */
export type ToolCategory = 'network' | 'system' | 'security' | 'docs';

/** Fonction de nettoyage optionnelle appelée quand on quitte l'outil. */
export type Teardown = () => void;

export interface ToolDefinition {
  readonly id: ToolId;
  readonly category: ToolCategory;
  /** Abréviation de deux caractères affichée quand la barre latérale est repliée. */
  readonly abbr: string;
  /** Titre complet affiché en en-tête de l'outil. */
  readonly title: string;
  /** Libellé court de la navigation latérale. */
  readonly navLabel: string;
  /** Résumé d'une ligne sous le titre. */
  readonly summary: string;
  /** Monte l'interface de l'outil dans `container` (déjà vide). */
  readonly mount: (container: HTMLElement) => Teardown | void;
}
