/** Constat d'analyse partagé par l'inspecteur JWT et l'analyseur d'en-têtes. */
export type Severity = 'danger' | 'warning' | 'info' | 'ok';

export interface Finding {
  readonly severity: Severity;
  readonly title: string;
  readonly detail?: string;
}

export const SEVERITY_ORDER: readonly Severity[] = ['danger', 'warning', 'info', 'ok'];

export const SEVERITY_LABEL: Readonly<Record<Severity, string>> = {
  danger: 'Critique',
  warning: 'Attention',
  info: 'Info',
  ok: 'Conforme',
};

export function sortFindings(findings: readonly Finding[]): Finding[] {
  return [...findings].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
}
