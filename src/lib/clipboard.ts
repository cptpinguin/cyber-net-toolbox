/**
 * Copie dans le presse-papiers via l'API asynchrone Clipboard.
 * Aucune requête réseau ; exige un contexte sécurisé (HTTPS ou localhost).
 * Pas de repli sur document.execCommand('copy'), API dépréciée.
 */
export async function copyText(text: string): Promise<boolean> {
  if (!window.isSecureContext || !('clipboard' in navigator)) return false;
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}
