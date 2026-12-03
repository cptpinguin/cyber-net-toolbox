/**
 * Routage par fragment : "#/<id>".
 * Le fragment n'est jamais transmis au serveur (ni requête, ni Referer).
 * INVARIANT : il ne contient que l'identifiant d'un outil, jamais une saisie.
 */
export const ROUTE_PREFIX = '#/';

export function routeHref(id: string): string {
  return `${ROUTE_PREFIX}${id}`;
}

/** Renvoie l'identifiant si le fragment correspond exactement à un outil connu. */
export function parseRoute<T extends string>(hash: string, known: readonly T[]): T | null {
  if (!hash.startsWith(ROUTE_PREFIX)) return null;
  const candidate = hash.slice(ROUTE_PREFIX.length);
  return known.find((id) => id === candidate) ?? null;
}

/**
 * Démarre l'écoute de `hashchange`. Toute URL non canonique (fragment
 * inconnu, query string) est réécrite via replaceState, sans entrée
 * d'historique, afin qu'aucune donnée parasite ne reste dans l'URL.
 */
export function startRouter<T extends string>(
  known: readonly T[],
  fallback: T,
  onChange: (id: T) => void,
): () => void {
  const apply = (): void => {
    const { pathname, search, hash } = window.location;
    const id = parseRoute(hash, known) ?? fallback;
    const canonical = `${pathname}${routeHref(id)}`;
    if (search !== '' || hash !== routeHref(id)) {
      window.history.replaceState(null, '', canonical);
    }
    onChange(id);
  };
  window.addEventListener('hashchange', apply);
  apply();
  return () => window.removeEventListener('hashchange', apply);
}

export function navigate(id: string): void {
  window.location.hash = routeHref(id);
}

/**
 * Met l'URL en accord avec le panneau principal SANS entrée d'historique ni
 * événement hashchange : utilisé quand l'outil de gauche change par un
 * échange de panneaux (l'outil est déjà monté, rien à recharger).
 */
export function replaceRoute(id: string): void {
  if (window.location.hash === routeHref(id)) return;
  window.history.replaceState(null, '', `${window.location.pathname}${routeHref(id)}`);
}
