# go-mcp-file

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

Serveur **MCP Streamable HTTP en Go** donnant accès aux fichiers de dossiers configurés. Il expose onze outils de gestion de fichiers et une ressource MCP en lecture seule (`mcp-file:///...`).

## Démarrage rapide

Go 1.25 ou une version plus récente est requis.

1. Créez une configuration à partir de l’exemple :

   ```sh
   cp config.example.json config.json
   ```

2. Configurez les racines : chaque `path` doit être absolu, existant et différent de la racine du système de fichiers.
3. Démarrez le serveur :

   ```sh
   go run . -config config.json
   ```

L’endpoint MCP HTTP par défaut est `http://127.0.0.1:8080/mcp`. L’endpoint de santé `/healthz` renvoie `ok` et n’est pas authentifié.

### Accès distant

Pour écouter hors de l’interface loopback, définissez `auth_token_env` et placez le secret dans la variable d’environnement correspondante. Le client doit envoyer `Authorization: Bearer <secret>` sur `/mcp`.

> `/healthz` reste public. Filtrez son accès au niveau réseau ou du proxy si nécessaire. Pour une exposition distante, utilisez TLS via un reverse proxy et renseignez `allowed_origins` pour les clients navigateur. La valeur `*` est déconseillée.

### Transport stdio

Pour un lancement par un client MCP local :

```sh
go run . -stdio -config config.json
```

En mode stdio, seuls stdin et stdout portent le protocole MCP. Les logs et l’audit restent sur stderr.

- Le listener HTTP, ses en-têtes et son authentification ne sont pas utilisés.
- Les métriques sont désactivées, même si `metrics.enabled` vaut `true`.
- Les réglages HTTP invalides ou inapplicables sont ignorés.
- Les limites utiles aux opérations fichiers restent actives, notamment `max_concurrent_disk_ops`, `max_list_depth` et `max_list_work`.

## Racines

L’ancienne option `base_dir` reste prise en charge comme racine unique nommée `default`. Les clients existants n’ont donc pas à changer.

Pour utiliser plusieurs racines, remplacez `base_dir` par `roots`, une liste de `{id,path,access?,include_files?,exclude_files?,allow_sensitive_files?}`, puis choisissez `default_root`. Si celui-ci est omis, la première racine déclarée est utilisée.

- Chaque `access` défini contient des permissions par racine, combinées de manière restrictive avec les permissions globales. Les champs omis valent `false`.
- En l’absence de `access`, les permissions globales s’appliquent sans restriction supplémentaire.
- Chaque racine possède son propre magasin, sa politique, son quota, son verrou d’I/O et son `.mcp-trash`.
- Les IDs doivent être stables, uniques sans distinction de casse, et composés de lettres, chiffres, `-` ou `_`. Les IDs ambigus ou réservés, ainsi que les racines ou systèmes de fichiers invalides, sont refusés.
- Ne configurez pas `base_dir` en même temps que `roots`.

Tous les outils de fichier acceptent `root` (l’ID de la racine). S’il est omis, `default_root` est sélectionné. La casse exacte doit être utilisée pour référencer un ID, même si les doublons sont détectés sans distinction de casse.

`move_file` et `copy_file` restent confinés à la même racine : une valeur différente de `destination_root` est explicitement refusée. Les ressources `mcp-file:///chemin` utilisent aussi la racine par défaut. Pour choisir une racine, utilisez `mcp-file:///@ID/chemin`, par exemple `mcp-file:///@archive/reports/2026.txt`. Le segment `@ID` est réservé au sélecteur; chemins et politiques restent relatifs à la racine choisie.

## Configuration

La configuration est un objet JSON unique. Les champs inconnus et toute valeur JSON supplémentaire après cet objet sont refusés. Le fichier [`config.example.json`](config.example.json) contient un exemple multi-racines.

La [référence complète de configuration](CONFIGURATION.md) décrit les valeurs possibles, les défauts et les règles de validation. Le mode stdio ignore les paramètres exclusivement HTTP et désactive les métriques.

### Terminaison TLS avec Caddy

[`Caddyfile.example`](Caddyfile.example) montre un reverse proxy public avec HTTPS automatique et transfert MCP sans buffer.

- Gardez le serveur MCP lié à `127.0.0.1:8080` et remplacez le nom de domaine par un domaine DNS pointant vers la machine.
- En exposition distante, activez `auth_token_env` et configurez `allowed_origins` pour les clients navigateur.
- Ne définissez `trusted_proxy_cidrs` que pour les adresses des proxys de confiance.
- Le limiteur Caddy est facultatif et nécessite une compilation personnalisée avec `github.com/mholt/caddy-ratelimit`. Il complète, sans la remplacer, la limitation intégrée `requests_per_minute`.

## Outils

Les chemins sont relatifs au dossier racine et utilisent `/`. Les chemins absolus, les liens symboliques et les chemins qui sortent de la racine sont refusés. Les composants `..` sont normalisés tant que le résultat reste confiné; les URI de ressources refusent tout segment `..`.

Les opérations directes refusent les fichiers spéciaux. Lectures et écritures sont limitées par `max_file_bytes`; listings et recherches sont bornés par `max_list_entries`, `max_list_depth` et `max_list_work`. Les listings et `search_files` peuvent toutefois présenter des entrées non régulières avant qu’une opération directe sur celles-ci ne soit refusée.

### Lecture et écriture

- **`read_file`** — accepte `path`, `offset` (octets, 0 par défaut), `length` (octets, 0 signifie jusqu’à la limite permise), `metadata_only` (faux par défaut) et `encoding` (`utf8` par défaut ou `base64`). La réponse JSON contient la taille, la date de modification UTC, le SHA-256 du fichier entier, le nombre d’octets renvoyés et l’indicateur `truncated`. Une lecture UTF-8 refuse une plage non UTF-8.
- **`write_file`** — accepte `path`, `content`, `encoding` (`utf8` par défaut ou `base64`), `overwrite` et `create_parents` (faux par défaut), ainsi que `expected_sha256` (optionnel). Ce dernier exige `overwrite=true` et un fichier existant. Le SHA-256 actuel est vérifié avant l’écriture et doit correspondre aux 64 caractères hexadécimaux fournis, sans distinction de casse. Ce contrôle n’est pas un compare-and-swap atomique face aux écritures concurrentes. L’écriture est atomique et utilise le mode 0600.
- **`create_directory`** — accepte `path` et `create_parents` (faux par défaut). Crée uniquement dans la racine, en mode 0700.

### Listage, déplacement et suppression

- **`list_file`** — accepte `path` (optionnel, racine si omis), `recursive` (faux par défaut), `limit` (par défaut `max_list_entries`) et `cursor` (optionnel). Renvoie `{entries,next_cursor}`. Le curseur opaque est signé et lié au chemin et aux options du listing. `max_list_entries` plafonne aussi le total collecté pour la requête, pages suivantes comprises : au-delà, les entrées restantes ne sont pas accessibles par pagination et ce plafonnement n’est pas signalé.
- **`move_file` / `copy_file`** — acceptent `source`, `destination` et `create_parents` (faux par défaut). Le déplacement est atomique et sans remplacement. La copie ne concerne que les fichiers réguliers, est plafonnée par `max_file_bytes`, `max_stored_bytes` et `min_free_bytes`, et refuse les destinations existantes. Le déplacement exige `permissions.write` et `permissions.delete`; la création et la copie exigent `permissions.write`. Les contrôles de quotas sont préalables, non des réservations atomiques.
- **`delete_file`** — accepte `path`. Copie le fichier régulier et ses métadonnées dans le répertoire privé `.mcp-trash`, supprime l’original et renvoie un identifiant de restauration opaque. La copie temporaire peut nécessiter de l’espace disque supplémentaire; cet outil ne permet aucun effacement permanent.
- **`restore_file`** — accepte `restore_id`, exige `permissions.write` et restaure le fichier uniquement si son chemin d’origine est libre (sans écrasement). Les métadonnées sont horodatées et le SHA-256 est vérifié. `.mcp-trash` est exclu des listings et des opérations utilisateur.

### Métadonnées et recherche

- **`stat_file`** — accepte `path` et `hash` (booléen, faux par défaut). Renvoie la taille, le mode et la date de modification UTC; le SHA-256 est inclus si demandé. Si le fichier dépasse `max_file_bytes`, le hash est limité à cette taille et `hash_truncated` le signale.
- **`search_files`** — accepte `path` (répertoire de départ, racine par défaut), un motif glob `pattern` (nom d’entrée ou chemin relatif) et `limit` (optionnel, par défaut `max_list_entries`). Respecte `max_list_depth`, `max_list_work` et `max_list_entries`; renvoie `{results,truncated,scanned}` sans curseur. Les motifs suivent les règles glob du système de fichiers (`*`, `?`, classes); les résultats sont triés par chemin. Des entrées non répertoires, y compris des fichiers spéciaux, peuvent apparaître, mais une opération directe peut ensuite les refuser.
- **`search_content`** — accepte `path` (répertoire de départ, racine par défaut), une chaîne littérale UTF-8 `query`, `limit` (par défaut `max_list_entries`) et `context_bytes` (0–512). Les fichiers binaires sont ignorés; les expressions régulières ne sont pas acceptées. Renvoie `{results,truncated,scanned}`. Chaque résultat fournit le chemin, le numéro de ligne, la première occurrence sur cette ligne et son contexte. Nombre de fichiers lus, profondeur et travail sont bornés. Chaque fichier est limité à 1 Mio (ou `max_file_bytes` si plus petit); les fichiers dépassant cette limite sont ignorés et `truncated=true`.

`stat_file` et `search_content` exigent `permissions.read`; `search_files` exige `permissions.list`. Ces outils sont en lecture seule et produisent des événements d’audit.

### Permissions d’opération

Les configurations historiques restent permissives : en l’absence de `permissions`, la lecture, le listing, l’écriture et la suppression sont activés. Pour un accès strictement consultatif, configurez les permissions séparément (extrait à intégrer dans l’objet JSON) :

```json
"read_only": true,
"permissions": {"read": true, "list": true, "write": false, "delete": false}
```

`read_only` doit être cohérent avec `permissions` : le serveur refuse de démarrer si `write` ou `delete` vaut `true`. Les opérations désactivées renvoient l’erreur MCP stable `PERMISSION_DENIED` sans toucher aux fichiers.

## Sécurité et confinement

### Confinement natif obligatoire

Le serveur se relance dans un bac à sable avant d’ouvrir le socket. Il refuse de démarrer si le mécanisme n’est pas disponible; il n’existe pas de repli non confiné.

| OS | Mécanisme | Prérequis |
|---|---|---|
| Linux | Landlock LSM ABI 2+, `no_new_privs` | noyau 5.19+, Landlock actif |
| macOS | Seatbelt via `/usr/bin/sandbox-exec` | `sandbox-exec` disponible |
| Windows | AppContainer sans capabilities + ACL NTFS | Windows 10/Server 2016+, droits de modifier les ACL du dossier et de ses parents |

Sous Windows, le lanceur ajoute temporairement des ACE pour un SID AppContainer unique : traversée seule sur les parents et accès au dossier racine. Les droits sont hérités par les nouveaux fichiers. Des ACL existantes non héritables peuvent rendre certains fichiers inaccessibles (échec fermé voulu). N’utilisez pas de compte administrateur et sauvegardez/testez les ACL avant production.

Ces mécanismes restreignent le système de fichiers, pas le réseau. Toute personne autorisée à appeler les outils peut modifier les fichiers des dossiers configurés : appliquez le principe du moindre privilège. Les profils de confinement sont configurés pour toutes les racines, selon les permissions effectives de chacune.

### Politique globale des fichiers

Par défaut, toutes les opérations fichiers et ressources refusent :

- `.git` (à toute profondeur), `.env` et ses variantes;
- les clés privées et certificats : `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.keystore`, `*.ppk`, `*.asc`, `*.priv`, `*.private`, ainsi que `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519` et leurs variantes;
- les fichiers d’identifiants connus (`authorized_keys`, `known_hosts`, `.netrc`, `.npmrc`, `.pypirc`, `credentials` et variantes);
- les noms contenant `secret` ou `token`.

`include_files` est une liste facultative de motifs glob relatifs séparés par `/`; si elle est présente, seuls les chemins correspondants sont exposés. Les répertoires parents nécessaires restent traversables et peuvent apparaître dans les listings. `exclude_files` ajoute des refus et reste prioritaire sur l’inclusion.

Les motifs acceptent `*`, `?`, les classes de caractères et `**` comme segment complet pour zéro ou plusieurs segments. Les motifs absolus, contenant `..` ou un antislash, et les motifs invalides sont rejetés.

`allow_sensitive_files: true` désactive uniquement les exclusions intégrées pour les opérateurs qui doivent explicitement autoriser ces noms. Les règles `exclude_files`, l’inclusion, le confinement, les permissions et les contrôles de liens/traversées restent actifs. Cette option ne contourne aucun autre contrôle de sécurité.

### Ressources MCP en lecture seule

Le serveur publie le modèle `mcp-file:///{+path}` et accepte uniquement des URI locales `mcp-file:///...`. Le chemin est relatif à `default_root` ou à l’ID sélectionné; les segments sont séparés par `/` et percent-encodés individuellement. Par exemple, `notes/été.txt` devient `mcp-file:///notes/%C3%A9t%C3%A9.txt`.

Les hôtes, chemins absolus, segments `.`/`..`, requêtes et fragments sont refusés. La lecture suit `permissions.read` et les limites `max_file_bytes` et `max_concurrent_disk_ops`; elle vérifie les liens symboliques et ne retourne que des fichiers réguliers. L’UTF-8 est fourni en texte, les octets non UTF-8 comme blob MCP. Le MIME est détecté d’abord par extension, puis par contenu (type générique selon la détection). Les appels sont audités sans contenu.

### Journal d’audit

Par défaut, les requêtes d’outils fichier produisent un objet JSON par ligne sur `stderr`. Définissez `audit_file` avec un chemin de journal append-only pour utiliser un fichier; le serveur le crée et le force en mode `0600`, et échoue au démarrage s’il ne peut pas l’ouvrir.

Les événements comprennent l’horodatage UTC, l’opération, l’identifiant de requête, l’adresse du pair lorsqu’elle est disponible, une empreinte du jeton appelant propre au processus, un chemin ou identifiant, le résultat/code erreur et le nombre d’octets le cas échéant. Pour `restore_file`, le champ de chemin contient l’identifiant opaque de restauration, pas le chemin restauré; l’adresse cliente n’est pas renseignée.

Les jetons Bearer bruts, le contenu des fichiers, le base64 et les chemins absolus hôtes ne sont pas journalisés.

## Limites HTTP et ressources

Les contrôles de ressources ont des valeurs par défaut sûres et se règlent dans `config.example.json`; voir aussi la [référence de configuration](CONFIGURATION.md).

- Pour les paramètres numériques de ressources, `0` sélectionne la valeur par défaut, sauf `min_free_bytes` et `max_stored_bytes`, où `0` désactive le contrôle. Les valeurs négatives sont rejetées.
- Le limiteur par client utilise l’adresse du pair TCP, sauf si celui-ci appartient à `trusted_proxy_cidrs`. Dans ce cas uniquement, la première adresse valide de `X-Forwarded-For` peut être utilisée.
- Le SDK Streamable HTTP gère la création de session, sa terminaison protocolaire DELETE et la fermeture des sessions inactives.
- Les opérations disque sont bornées. Les parcours de liste et de recherche respectent l’annulation, la profondeur et le budget de travail.
- Les quotas sont vérifiés avant l’écriture ou la copie, sans réservation atomique : des opérations concurrentes peuvent dépasser `max_stored_bytes`. La vérification de l’espace libre est également best-effort face aux écritures externes concurrentes.
- Pour les flux de longue durée derrière un proxy, vérifiez la compatibilité entre `write_timeout_seconds` du serveur et les délais du proxy.

### Métriques Prometheus (facultatives)

Désactivées par défaut (`metrics.enabled: false`). Pour les activer, configurez `metrics: {"enabled": true, "listen": "127.0.0.1:9090"}`. Un listener dédié publie `GET /metrics`, indépendamment de `/mcp`.

L’adresse non loopback est refusée. Pour une collecte distante, placez un proxy authentifié sur la machine locale plutôt que d’exposer ce port. Les métriques HTTP ne contiennent que des compteurs globaux et une durée cumulée; aucune étiquette ne comprend chemin, adresse cliente, contenu, jeton ou chemin racine. Elles ne donnent aucun accès MCP et n’héritent pas de l’authentification MCP : leur exposition publique est déconseillée. Des délais courts et une taille d’en-tête bornée sont appliqués à ce serveur.

## Vérifications

```sh
go test ./...
go vet ./...
go build ./...
```

La CI compile et teste sur Ubuntu, macOS et Windows. Les tests unitaires couvrent le cycle de vie, les traversées et les liens symboliques; le confinement réel doit aussi être testé sur la machine de déploiement.
