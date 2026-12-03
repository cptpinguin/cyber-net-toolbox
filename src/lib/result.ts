/** Résultat explicite d'une opération faillible, sans exception pour les erreurs de saisie. */
export type Result<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: string };

export const ok = <T>(value: T): Result<T> => ({ ok: true, value });
export const err = (error: string): Result<never> => ({ ok: false, error });

/** Cite une saisie utilisateur dans un message, tronquée pour rester lisible. */
export function quote(input: string, max = 40): string {
  const text = input.length > max ? `${input.slice(0, max)}…` : input;
  return `« ${text} »`;
}
