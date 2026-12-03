/**
 * Modèle du contenu documentaire.
 *
 * SÉCURITÉ : aucune variante ne transporte de HTML. Chaque fragment est
 * converti en un nœud DOM précis par src/tools/docs/render.ts, via h() :
 * une chaîne devient toujours un nœud texte, même si elle contient « <script> ».
 *
 * RÈGLE ÉDITORIALE (vérifiée par src/data/data.test.ts) : dans les rubriques
 * « Prise en main », « Fondamentaux », « Modes d'emploi » et « Exemples », la
 * première occurrence d'un terme du glossaire dans une section ou un scénario est soit
 * un renvoi `{ term }`, soit immédiatement suivie d'une explication entre
 * parenthèses. Un débutant comprend ainsi chaque phrase sans chercher ailleurs.
 */
import type { ToolId } from '../app/types';
import type { Severity } from '../lib/findings';

/** Outils décrits par la documentation (tous sauf la documentation elle-même). */
export type DocumentedTool = Exclude<ToolId, 'docs'>;

/** Ordre du registre (donc des catégories de la barre latérale). */
export const DOCUMENTED_TOOLS: readonly DocumentedTool[] = [
  'cidr', 'firewall', 'headers', 'chmod', 'lvm', 'regex', 'diff', 'jwt', 'encoding', 'ssh', 'secrets',
];

/** Fragment de texte enrichi. */
export type Inline =
  | string
  | { readonly code: string }
  | { readonly kbd: string }
  | { readonly strong: string }
  /** Renvoi vers une entrée du glossaire (identifiant `term`), affiché `label`. */
  | { readonly term: string; readonly label: string }
  /** Lien interne vers un outil (#/<outil>). */
  | { readonly tool: DocumentedTool; readonly label: string };

export type Rich = readonly Inline[];

export type Block =
  | { readonly kind: 'p'; readonly text: Rich }
  | { readonly kind: 'list'; readonly ordered: boolean; readonly items: readonly Rich[] }
  /** Bloc de commandes copiable (rendu par codeBlock()). Contenu littéral, jamais interprété. */
  | { readonly kind: 'code'; readonly title: string; readonly code: string }
  | {
    readonly kind: 'table';
    readonly caption: string;
    readonly head: readonly string[];
    readonly rows: readonly (readonly Rich[])[];
  }
  | { readonly kind: 'callout'; readonly tone: Severity; readonly title: string; readonly text: Rich };

export interface DocSection {
  /** kebab-case, unique dans toute la documentation. */
  readonly id: string;
  readonly title: string;
  /** Une phrase, visible même quand l'accordéon est replié. */
  readonly summary: string;
  /** Synonymes supplémentaires pour la recherche. */
  readonly keywords?: readonly string[];
  readonly blocks: readonly Block[];
}

export interface DocChapter {
  readonly id: string;
  readonly title: string;
  readonly intro: string;
  /** Outil associé : cible du bouton « Aide sur cet outil ». */
  readonly tool?: DocumentedTool;
  readonly sections: readonly DocSection[];
}

export type Level = 'débutant' | 'intermédiaire' | 'avancé';

export interface Scenario {
  readonly id: string;
  readonly tool: DocumentedTool;
  readonly title: string;
  readonly level: Level;
  /** Contexte et problème rencontré. */
  readonly context: readonly Block[];
  /** Étape par étape dans l'outil (liste ordonnée). */
  readonly steps: readonly Rich[];
  /** Interprétation du résultat. */
  readonly interpretation: readonly Block[];
  /** Pièges à éviter. */
  readonly pitfalls: readonly Rich[];
  readonly keywords?: readonly string[];
}

export interface GlossaryEntry {
  readonly id: string;
  readonly term: string;
  /**
   * Variantes du terme (pluriel, synonyme, traduction). Elles servent à la
   * recherche ET à la détection automatique de première occurrence.
   */
  readonly aliases?: readonly string[];
  /** 1 à 3 phrases, sans jargon non expliqué. */
  readonly definition: Rich;
  readonly tools: readonly DocumentedTool[];
  readonly seeAlso?: readonly string[];
  /** Référence normative, en texte (aucun lien externe n'est autorisé). */
  readonly reference?: string;
  /**
   * false : terme trop courant en français pour la détection automatique
   * (ex. « origine », « RFC » cité partout entre parenthèses).
   */
  readonly detect?: boolean;
}
