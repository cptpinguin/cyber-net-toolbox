# CLAUDE.md — cyber-net-toolbox

Boîte à outils web cybersécurité, réseau et administration Linux, 100 % côté client,
déployée sur Vercel. Cible : poste de travail uniquement (aucune contrainte mobile).
Stack : Vite 8 + TypeScript 7 (strict) + CSS natif. Aucune dépendance de production.

## Invariants de sécurité (non négociables)

1. **Aucune requête réseau sortante.** Pas de fetch/XHR/WebSocket/sendBeacon, pas de
   CDN, pas de police distante, pas d'analytics ni de télémétrie. La CSP de
   `vercel.json` (`default-src 'none'`, `connect-src 'none'`, Trusted Types) est
   verrouillée par `tests/security-headers.test.ts` : ne pas affaiblir ce test.
2. **Aucune saisie utilisateur dans l'URL** (ni query, ni fragment). Le fragment ne
   contient que l'identifiant d'un outil (`#/cidr`) ; le routeur purge le reste.
3. **Rendu DOM exclusivement via `h()` / `setText()` de `src/lib/dom.ts`.**
   Interdits : affectations HTML (`.innerHTML`, `.outerHTML`, `insertAdjacentHTML`),
   `document.write`, `eval`, `new Function`, attributs `on*`, attribut `style`,
   `href` non fragment. Contrôlé par `scripts/check-unsafe-sinks.mjs` (build) et
   par Trusted Types (navigateur). Le même scanner refuse les API réseau (invariant 1)
   et la navigation hors document (`location.href =`, `assign`, `replace`,
   `window.open`) : la CSP ne bloque pas ce canal d'exfiltration. Seul
   `location.hash` est autorisé.
4. **Zéro dépendance de production.** Toute nouvelle devDependency doit être
   justifiée ; `.npmrc` impose `ignore-scripts=true` et `save-exact=true`.
5. **Opérations IPv4 bit à bit** : toujours terminer par `>>> 0` (entiers non signés).
6. **Cryptographie** : Web Crypto API uniquement (`crypto.subtle`,
   `crypto.getRandomValues`). Jamais `Math.random` pour de l'entropie.
7. **Sorties destinées à un shell** (pare-feu) : n'interpoler que des valeurs
   re-formatées depuis des données validées (entiers, adresses) ou filtrées par
   liste blanche (commentaire). Refuser, ne jamais nettoyer silencieusement.
   Toute évolution de la syntaxe nftables se valide avec `nft -c -f`, celle de la
   sortie Nginx avec `nginx -t` (origines CSP filtrées par regex stricte).
8. Pas de `data:` URI ni de style inline : `vite.config.ts` fixe
   `assetsInlineLimit: 0` et désactive le polyfill modulepreload (qui utilise fetch).
   Une valeur dynamique (largeur du split) passe par un attribut `data-*` et des
   règles CSS statiques (`[data-ratio="N"]`, 25 à 75, testées par `layout.test.ts`).
9. **Commandes générées** (chmod, LVM, sshd) : chemins, noms et comptes validés par
   liste blanche, refus explicite sinon ; contrôles en lecture seule et sauvegarde
   (`.bak`) proposés avant toute écriture. La validation de `sshd_config` se fait
   avec `sshd -t` sur une machine équipée d'OpenSSH.

## Architecture

```
src/
  main.ts                 amorçage (CSS + startApp)
  app/types.ts            ToolId, ToolCategory, ToolDefinition (abbr, category)
  app/registry.ts         CATEGORIES (4) et 12 outils ordonnés (ordre = touches 1..0, -, =),
                          catégories contiguës, docs en dernier
  app/router.ts           routage par fragment, normalisation via replaceState
  app/shortcuts.ts        raccourcis (logique pure resolveShortcut + installation)
  app/layout.ts           logique pure de l'espace de travail : split (2 panneaux, jamais
                          le même outil deux fois), ratio 25-75, échange, placement de
                          l'aide, persistance sessionStorage (safeRead/safeWrite)
  app/shell.ts            barre latérale repliable, barre supérieure, deux panneaux,
                          séparateur redimensionnable, mount/teardown, « Aide sur cet outil »
  lib/dom.ts              fabrique DOM sûre (listes fermées balises/attributs)
  lib/clipboard.ts        navigator.clipboard.writeText
  lib/components.ts       composants réutilisables (copyButton, field, codeBlock...)
  lib/result.ts           type Result<T> pour les erreurs de saisie (pas d'exception)
  lib/bytes.ts            UTF-8 (TextDecoder fatal), Base64/Base64URL/Hex stricts
  lib/findings.ts         Severity (danger/warning/info/ok), Finding, tri par gravité
  lib/time.ts             formatage des dates (locale, ISO UTC, relatif)
  styles/tokens.css       variables du thème sombre
  styles/base.css         mise en page et composants
  tools/<outil>/<outil>.ts  logique pure, sans DOM, testée (Vitest, env node)
  tools/<outil>/view.ts     rendu via h(), exporte mount(container)
  tools/cidr/             calculateur IPv4 (parseIPv4, computeSubnet, classifyScope)
  tools/firewall/         générateur ufw / nftables (réutilise parseNetwork de cidr)
  tools/jwt/              inspecteur JWT (RFC 7519/7515) : décodage, alg, dates ;
                          la signature n'est JAMAIS vérifiée (pas de clé côté client)
  tools/encoding/         Base64/Base64URL/URL/Hex, SHA-256/384/512 via crypto.subtle,
                          empreinte de fichier (File API, 512 Mio max)
  tools/headers/          generator.ts (Vercel + Nginx) et analyzer.ts (sortie curl -sI) ;
                          les deux sont croisés en test (générateur et vercel.json sans alerte)
  tools/chmod/            octal <-> symbolique, bits spéciaux, analyse, umask, commandes
  tools/lvm/              plans create/extend/reduce (étapes, critiques, contrôles), XFS
                          jamais réduit, fstab par UUID
  tools/regex/            compile, heuristique ReDoS (bloquante), exécution bornée
                          (MAX_TEXT_LENGTH, TIME_BUDGET_MS), traduction grep -E/-P,
                          library.ts (motifs et journaux d'exemple)
  tools/diff/             LCS (bornes MAX_LINES/MAX_CELLS), format unifié compatible patch
  tools/ssh/              ssh-keygen/ssh-copy-id (Linux + PowerShell), drop-in sshd
                          (00-hardening.conf par défaut), analyse du risque de verrouillage
  tools/secrets/          mots de passe, phrases de passe (wordlist.ts, 1296 mots), clés,
                          UUID v4/inspection v1-v8 (RFC 9562), entropie et seuils ANSSI ;
                          aléa injectable (RandomSource) pour les tests
  tools/docs/             documentation : search.ts (recherche pure), catalog.ts (index),
                          render.ts (Block/Inline -> h()), navigation.ts (aide contextuelle
                          en mémoire, l'URL reste #/docs), view.ts (onglets, accordéons)
  data/                   contenu pédagogique typé : model.ts, build.ts (constructeurs),
                          docs.ts (prise en main + fondamentaux), basics-admin.ts (chapitres
                          chmod, LVM, regex, diff, SSH, secrets), guides.ts + guides-admin.ts
                          (modes d'emploi, 6 sections par outil), scenarios.ts +
                          scenarios-admin.ts (exemples), glossary.ts,
                          editorial.ts (vérificateur de la règle éditoriale)
tests/                    tests transverses (politique d'en-têtes)
scripts/                  outillage de build (.mjs, hors tsconfig)
```

Ajouter un outil : créer `src/tools/<id>/`, ajouter `ToolId`, puis l'entrée dans
`registry.ts` dans le bloc de sa catégorie (catégories contiguës, abréviation unique
de deux majuscules), avant `docs` qui reste en dernier ; le shell gère titre, résumé,
navigation et focus. Ajouter aussi son libellé dans `TOOL_NAMES` (catalog.ts, vérifié
par test), son identifiant dans `DOCUMENTED_TOOLS` (model.ts), son chapitre dans
`BASICS`, son mode d'emploi dans `GUIDES` (même plan en 6 sections, libellés
identiques à ceux de sa vue) et au moins 3 exemples. La rangée du haut limite le
nombre d'outils à 12 (`TOP_ROW_CODES`, vérifié par test).

Raccourcis (hors champ de saisie) : `1`–`9`, `0`, `-`, `=` sélectionnent l'outil du
panneau gauche (détection par `event.code`, compatible AZERTY, pavé numérique
accepté ; Alt+chiffre est réservé au navigateur), `b` replie la barre latérale, `s`
bascule le mode Split, `?` ouvre la documentation (`event.key`, prioritaire sur
`Minus`), `/` focus premier champ, `Échap` quitte. Ctrl/Meta/Alt : ignorés.

Espace de travail : le fragment `#/<id>` suit le panneau gauche ; en mode Split,
« Aide sur cet outil » ouvre la documentation dans l'autre panneau
(`placeHelp`), sinon dans le panneau courant. Les vues qui posent des minuteries
ou des écouteurs globaux renvoient une fonction de nettoyage (teardown).

## Documentation intégrée (`src/data/`)

- Contenu en données typées (`Block`, `Inline`), jamais en HTML ni en Markdown ; rendu
  uniquement par `render.ts` via `h()`. Aucun lien externe (`isSafeHref` n'admet que
  les fragments) : citer les références (RFC, OWASP, ANSSI) en texte.
- Règle éditoriale testée (`data.test.ts`) : dans une section ou un scénario, la
  première occurrence d'un terme du glossaire (terme ou alias) est un renvoi `t()`
  ou est suivie d'une parenthèse explicative. Un terme hors glossaire s'explique
  entre parenthèses. Un nouvel alias trop courant en français produit des faux
  positifs : préférer `detect: false`.
- Pas de dérive : importer les valeurs du code (`UFW_BASELINE`, limites, CSP de
  `vercel.json`) plutôt que les recopier ; reprendre les libellés exacts des outils.
- Exemples : adresses RFC 5737 et domaines RFC 2606 uniquement.
- Le texte est scanné comme du code : ne pas écrire un nom d'API réseau suivi d'une
  parenthèse, ni un accès HTML interdit, même dans un commentaire.
- Cinq onglets : Prise en main, Fondamentaux (notions), Modes d'emploi (notice de
  l'écran, cible du bouton « Aide sur cet outil »), Exemples (scénarios), Glossaire.
  Toute modification d'un libellé dans une vue d'outil se reporte dans `guides.ts`
  (ou `guides-admin.ts`).
- Au moins 3 scénarios par outil (36 au total, vérifié par test), plan
  Contexte → Étapes → Interprétation → Pièges. Sources citées en texte : pages de
  manuel, RFC (4122/9562 pour les UUID), ANSSI, OWASP.
- Aucune consigne propre au mobile (test : pas de section `mobile` dans START).
- Les commandes données couvrent Linux et, quand elle diffère, la variante Windows
  (`curl.exe` sous PowerShell, `Get-FileHash`, `NUL` au lieu de `/dev/null`).
- Import statique assumé (pas de chargement différé) : disponibilité immédiate.

## Commandes

| Commande | Rôle |
|---|---|
| `npm ci` | installation reproductible depuis le lockfile |
| `npm run dev` | serveur de dev (la CSP ne s'y applique PAS) |
| `npm test` / `npm run test:watch` | Vitest, environnement node |
| `npm run typecheck` | `tsc --noEmit` (app + vite.config.ts) |
| `npm run check:sinks` | sinks DOM, API réseau et navigation dans `src/` et `index.html` |
| `npm run check:dist` | même scanner sur le bundle `dist/` (code injecté par Vite ou une dépendance) |
| `npm run build:ci` | typecheck + tests + sinks + build + scan du bundle — exécuté par Vercel et la CI |
| `npm run preview` | sert `dist/` AVEC les en-têtes de `vercel.json` (test de la CSP) |

## Déploiement

- Projet Vercel `cyber-net-toolbox`, preset `vite`, sortie `dist/`, Node >= 22.12.
- Les déploiements sont protégés par SSO Vercel : tester la CSP en local via
  `npm run preview` (mêmes en-têtes que la production).
- `vercel.json` : utiliser `headers` / `rewrites`, jamais la propriété dépréciée `routes`.
- La barre d'outils Vercel injectée sur les previews est bloquée par la CSP : les
  violations correspondantes dans la console sont attendues.

## Intégration continue

- `.github/workflows/ci.yml` : `npm ci`, `npm audit signatures`, `npm audit`, `npm run build:ci`
  sur Node 22.12.0 (minimum de `engines`) et 26.x (version Vercel).
- Actions épinglées par SHA de commit complet + commentaire `# vX.Y.Z` ; vérifier un
  nouveau SHA avec `git ls-remote https://github.com/<owner>/<action>.git 'refs/tags/vX.Y.Z*'`
  (pour un tag annoté, épingler la ligne `^{}`). Respecter un délai de carence avant
  d'adopter une version tout juste publiée.
- `permissions: {}` au niveau du workflow, `contents: read` pour le job ; jamais
  `pull_request_target` ni `workflow_run` ; `persist-credentials: false` ; pas de cache.
- `.github/dependabot.yml` : github-actions et npm, hebdomadaire, délai de carence de
  7 jours (`cooldown.default-days`), mineures/correctifs groupés, majeures isolées.
  Ne pas fusionner une PR Dependabot d'action sans vérifier le SHA proposé.
- Toute modification du workflow ou de Dependabot se valide avec `actionlint` et
  `zizmor --strict-collection --persona=pedantic .` (outils locaux, hors CI).

## Méthode de travail

Développement par phases avec validation explicite de l'utilisateur entre chaque
phase. Pas de Pull Request sans demande explicite. Expliquer le raisonnement avant
d'écrire du code ; réponses en français, sans émoticônes.
