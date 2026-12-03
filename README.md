# cyber-net-toolbox

Boîte à outils web de cybersécurité et de réseau, **100 % côté client**.
Rien de ce que vous saisissez ne quitte votre navigateur : aucune requête réseau
après le chargement, aucune statistique, aucune ressource tierce.

Stack : Vite 8, TypeScript 7 (strict), CSS natif. Aucune dépendance de production.

## Outils

| Touche | Outil | Ce qu'il fait |
|---|---|---|
| `1` | Sous-réseaux CIDR | Adresse réseau, broadcast, plage utilisable, représentation binaire, portée (privée, publique, CGNAT, documentation…), détection d'un wildcard collé à la place d'un masque |
| `2` | Inspecteur JWT | Décodage de l'en-tête et de la charge utile, dates en clair, constats de sécurité (`alg: none`, absence d'`exp`, `jku`/`kid` suspects…). La signature n'est **jamais** vérifiée : il faudrait la clé du serveur |
| `3` | Pare-feu ufw / nftables | Génère des règles et un socle « tout refuser en entrée » ; avertit des expositions sensibles et de l'ordre des règles |
| `4` | Encodage / Hachage | Base64, Base64URL, URL, hexadécimal ; empreintes SHA-256/384/512 de texte ou de fichier (jusqu'à 512 Mio) via Web Crypto, avec comparaison à une empreinte attendue |
| `5` | En-têtes HTTP | Générateur (Vercel, Nginx) et analyseur de la sortie de `curl -sI` |
| `6` ou `?` | Documentation et glossaire | Voir ci-dessous |

Raccourcis : `1` à `6` et `?` hors des champs de saisie (touches physiques,
compatibles AZERTY), `/` place le curseur dans le premier champ, `Échap` quitte le
champ. Ni Ctrl ni Alt : Alt + chiffre est réservé au navigateur.

## Documentation intégrée

Le sixième module est un guide pédagogique complet, consultable hors de tout site externe :

- **Prise en main** : pourquoi l'outil est plus sûr qu'un site public, comment le
  vérifier soi-même (F12 › Réseau, CSP), ses limites, raccourcis, usage mobile.
- **Fondamentaux** : un chapitre par outil (réseau et IP, pare-feu et flux,
  authentification et JWT, encodage/hachage/chiffrement, sécurité web et en-têtes).
- **Modes d'emploi** : la notice de chaque outil, sur le même plan : à quoi il
  sert, avant de commencer (y compris les variantes Windows), l'écran champ par
  champ, lire les résultats, appliquer/vérifier/annuler, comment ça marche.
- **Exemples** : 18 scénarios terrain, chacun structuré
  Contexte → Étapes → Interprétation → Pièges.
- **Glossaire** de A à Z (93 termes), avec index alphabétique et renvois croisés.

Une recherche instantanée (insensible aux accents) couvre les cinq rubriques.
Chaque outil propose un bouton « Aide sur cet outil » qui ouvre son mode
d'emploi. Règle éditoriale vérifiée par test : chaque terme technique est
expliqué entre parenthèses ou relié au glossaire dès sa première apparition.

Les exemples utilisent exclusivement des adresses et domaines réservés à la
documentation (RFC 5737, RFC 2606). N'y collez pas de données d'entreprise
réelles : même traitées localement, elles restent exposées à l'historique du
presse-papiers, aux extensions du navigateur et au partage d'écran.

## Sécurité

- **CSP verrouillée** dans `vercel.json` : `default-src 'none'`, `connect-src 'none'`,
  `frame-ancestors 'none'`, Trusted Types imposé. Testée par
  `tests/security-headers.test.ts`.
- **Rendu DOM sûr** : tout passe par `h()` / `setText()` (`src/lib/dom.ts`), jamais
  par une chaîne HTML.
- **Scanner** `scripts/check-unsafe-sinks.mjs` : refuse les sinks HTML, les API
  réseau et la navigation hors document, dans les sources **et** dans le bundle.
- **Aucune saisie dans l'URL** : le fragment ne contient que l'identifiant d'un outil.

Vérification par vous-même : ouvrez F12 › Réseau, utilisez les outils, et constatez
qu'aucune requête n'apparaît.

## Développement

Prérequis : Node.js 22.12 ou plus récent.

```bash
npm ci
```

```bash
npm run dev
```

```bash
npm run build:ci
```

```bash
npm run preview
```

- `npm ci` : installation reproductible depuis le lockfile (`.npmrc` désactive les
  scripts d'installation) ;
- `npm run dev` : serveur de développement (la CSP ne s'y applique **pas**) ;
- `npm run build:ci` : typecheck, tests Vitest, scanner des sources, build, scanner
  du bundle, exactement comme la CI et Vercel ;
- `npm run preview` : sert `dist/` avec les en-têtes de `vercel.json`, pour tester
  la CSP en conditions réelles.

Ajouter un outil : créer `src/tools/<id>/` (logique pure testée + `view.ts`),
ajouter l'identifiant dans `src/app/types.ts`, puis l'entrée dans
`src/app/registry.ts`. Penser au chapitre de documentation et aux scénarios
correspondants dans `src/data/`.

## Licence

MIT (voir `package.json`).
