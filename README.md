# cyber-net-toolbox

Boîte à outils web de cybersécurité et de réseau, **100 % côté client**.
Rien de ce que vous saisissez ne quitte votre navigateur : aucune requête réseau
après le chargement, aucune statistique, aucune ressource tierce.

Stack : Vite 8, TypeScript 7 (strict), CSS natif. Aucune dépendance de production.

## Outils

Application pensée pour un **poste de travail** (écran large, à côté d'un terminal) :
12 modules répartis en 4 catégories dans une barre latérale repliable.

| Touche | Catégorie | Module | Ce qu'il fait |
|---|---|---|---|
| `1` | Réseau | Sous-réseaux CIDR | Adresse réseau, broadcast, plage utilisable, représentation binaire, portée (privée, publique, CGNAT, documentation…), détection d'un wildcard collé à la place d'un masque |
| `2` | Réseau | Pare-feu ufw / nftables | Génère des règles et un socle « tout refuser en entrée » ; avertit des expositions sensibles et de l'ordre des règles |
| `3` | Réseau | En-têtes HTTP | Générateur (Vercel, Nginx) et analyseur de la sortie de `curl -sI` |
| `4` | Système & Linux | Permissions chmod | Grille rwx, notations octale et symbolique synchronisées, bits SUID/SGID/sticky, analyse de sécurité, calculateur umask, commandes `chmod` et `stat` |
| `5` | Système & Linux | Stockage LVM | Création, extension et réduction d'un volume (PV, VG, LV, ext4/XFS, fstab par UUID), étapes commentées, contrôles en lecture seule, garde-fous (disque système, XFS non réductible) |
| `6` | Système & Linux | Regex / Logs | Test d'expressions régulières sur des journaux (auth.log, Nginx, syslog), groupes capturés, valeurs les plus fréquentes, équivalent `grep`/`sort`/`uniq`, détection des motifs à risque ReDoS |
| `7` | Système & Linux | Comparateur diff | Différences ligne par ligne (LCS), zones inchangées repliées, sortie au format unifié applicable avec `patch` |
| `8` | Sécurité & Crypto | Inspecteur JWT | Décodage de l'en-tête et de la charge utile, dates en clair, constats de sécurité (`alg: none`, absence d'`exp`, `jku`/`kid` suspects…). La signature n'est **jamais** vérifiée : il faudrait la clé du serveur |
| `9` | Sécurité & Crypto | Encodage / Hachage | Base64, Base64URL, URL, hexadécimal ; empreintes SHA-256/384/512 de texte ou de fichier (jusqu'à 512 Mio) via Web Crypto, avec comparaison à une empreinte attendue |
| `0` | Sécurité & Crypto | SSH / sshd | Commandes de génération de clé (Ed25519 par défaut), installation Linux et Windows, permissions, fichier de durcissement `sshd_config.d`, analyse du risque de verrouillage |
| `-` | Sécurité & Crypto | Secrets / Entropie | Mots de passe, phrases de passe, clés brutes et UUID v4 tirés par `crypto.getRandomValues` ; analyse d'entropie (repères ANSSI) ; inspection d'un UUID (version, date) |
| `=` ou `?` | Documentation | Documentation et glossaire | Voir ci-dessous |

### Raccourcis et espace de travail

| Touche | Action |
|---|---|
| `1` … `0`, `-`, `=` | Changer d'outil (rangée du haut, touches physiques : sur AZERTY, `)` tient lieu de `-`) |
| `b` | Replier / déplier la barre latérale (abréviations et infobulles une fois repliée) |
| `s` | Mode Split : deux outils côte à côte |
| `?` | Documentation |
| `/` | Placer le curseur dans le premier champ |
| `Échap` | Quitter le champ |

Les raccourcis ne s'appliquent pas pendant une saisie. Ni Ctrl ni Alt : Alt +
chiffre est réservé au navigateur.

**Mode Split** (bouton « Mode Split (2 panneaux) » ou `s`) : chaque panneau a son
sélecteur d'outil et un bouton ×. Le bouton ⇄ échange les panneaux. Le séparateur
se déplace entre 25 et 75 %, à la souris ou au clavier (flèches, Début/Fin), et
« 50 / 50 » rétablit l'égalité. Le bouton « Aide sur cet outil » ouvre le mode
d'emploi dans l'**autre** panneau : la notice reste lisible à côté de l'outil.
Le fragment d'URL (`#/<outil>`) suit le panneau gauche. L'état de la barre latérale
et de la disposition est conservé le temps de la session (`sessionStorage`).

## Documentation intégrée

Le dernier module est un guide pédagogique complet, consultable hors de tout site externe :

- **Prise en main** : pourquoi l'outil est plus sûr qu'un site public, comment le
  vérifier soi-même (F12 › Réseau, CSP), ses limites, raccourcis, espace de travail
  (barre latérale, mode Split).
- **Fondamentaux** : un chapitre par thème (réseau et IP, pare-feu et flux, sécurité
  web et en-têtes, permissions Unix, stockage LVM, expressions régulières et
  journaux, comparaison de textes, authentification et JWT,
  encodage/hachage/chiffrement, clés SSH, secrets et entropie).
- **Modes d'emploi** : la notice de chaque outil, sur le même plan : à quoi il
  sert, avant de commencer (y compris les variantes Windows), l'écran champ par
  champ, lire les résultats, appliquer/vérifier/annuler, comment ça marche.
- **Exemples** : 36 scénarios terrain (au moins 3 par outil), chacun structuré
  Contexte → Étapes → Interprétation → Pièges.
- **Glossaire** de A à Z (111 termes), avec index alphabétique et renvois croisés.

Une recherche instantanée (insensible aux accents) couvre les cinq rubriques.
Chaque outil propose un bouton « Aide sur cet outil » qui ouvre son mode
d'emploi. Règle éditoriale vérifiée par test : chaque terme technique est
expliqué entre parenthèses ou relié au glossaire dès sa première apparition.
Sources citées en texte (aucun lien sortant) : pages de manuel POSIX/Linux, RFC
(dont 4122/9562 pour les UUID), recommandations ANSSI, OWASP.

Les exemples utilisent exclusivement des adresses et domaines réservés à la
documentation (RFC 5737, RFC 2606). N'y collez pas de données d'entreprise
réelles : même traitées localement, elles restent exposées à l'historique du
presse-papiers, aux extensions du navigateur et au partage d'écran.

Les commandes produites (chmod, LVM, sshd, pare-feu) sont des **propositions à
relire** : l'outil ne voit pas votre système. Exécutez d'abord les contrôles en
lecture seule et sauvegardez toute configuration avant de la modifier.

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
`src/app/registry.ts` (catégorie, abréviation à deux lettres ; 12 touches au
maximum sur la rangée du haut). Penser au chapitre des fondamentaux, au mode
d'emploi et à au moins trois scénarios dans `src/data/` (vérifié par les tests).

## Licence

MIT (voir `package.json`).
