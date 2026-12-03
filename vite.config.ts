import { defineConfig } from 'vitest/config';
import vercelConfig from './vercel.json' with { type: 'json' };

/**
 * Source unique de vérité pour les en-têtes de sécurité : on relit le bloc
 * global "/(.*)" de vercel.json et on l'applique à `vite preview`.
 * Ainsi, `npm run preview` reproduit la CSP de production à l'identique.
 * Le serveur de dev (`vite`) n'en hérite volontairement pas : le HMR repose
 * sur des styles injectés et un WebSocket, incompatibles avec cette CSP.
 */
const globalRule = vercelConfig.headers.find((rule) => rule.source === '/(.*)');
if (!globalRule) {
  throw new Error('vercel.json : bloc d\'en-têtes global "/(.*)" introuvable');
}
const securityHeaders = Object.fromEntries(
  globalRule.headers.map(({ key, value }) => [key, value]),
);

export default defineConfig({
  build: {
    // Le polyfill modulepreload utilise fetch(), bloqué par connect-src 'none'.
    modulePreload: { polyfill: false },
    // Pas d'inlining en data: URI (bloqué par img-src/font-src 'self').
    assetsInlineLimit: 0,
    sourcemap: false,
  },
  preview: {
    headers: securityHeaders,
  },
  test: {
    environment: 'node',
    // Par défaut, Vitest remplace le contenu des CSS par une chaîne vide, même
    // avec ?raw : layout.test.ts vérifie les règles de ratio de base.css.
    css: { include: [/src\/styles\/base\.css/] },
    include: ['src/**/*.test.ts', 'tests/**/*.test.ts', 'scripts/**/*.test.mjs'],
  },
});
