const UNITS: ReadonlyArray<readonly [Intl.RelativeTimeFormatUnit, number]> = [
  ['year', 31_536_000], ['month', 2_592_000], ['day', 86_400], ['hour', 3_600], ['minute', 60], ['second', 1],
];

const RELATIVE = new Intl.RelativeTimeFormat('fr', { numeric: 'auto' });
const ABSOLUTE = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'full', timeStyle: 'medium' });

/** Date absolue lisible ; null si hors de la plage représentable par Date (±8,64e15 ms). */
export function formatAbsolute(seconds: number): string | null {
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? null : ABSOLUTE.format(date);
}

export function formatIsoUtc(seconds: number): string | null {
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

/** "il y a 3 heures", "dans 2 jours" : unité la plus grande non nulle. */
export function formatRelative(seconds: number, nowSeconds: number): string {
  const diff = seconds - nowSeconds;
  for (const [unit, size] of UNITS) {
    if (Math.abs(diff) >= size || unit === 'second') {
      return RELATIVE.format(Math.trunc(diff / size), unit);
    }
  }
  return RELATIVE.format(0, 'second');
}
