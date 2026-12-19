# go-mcp-file

Serveur **MCP Streamable HTTP en Go** exposant uniquement les fichiers d’un dossier configuré, avec les outils `read_file`, `list_file`, `write_file`, `create_directory`, `move_file`, `copy_file`, `delete_file` et `restore_file`.

## Démarrage

Go 1.25+ est requis.

```sh
cp config.example.json config.json
# Configurer roots: chaque path est absolu, existant et différent de la racine.
go run . -config config.json
```

Endpoint MCP : `http://127.0.0.1:8080/mcp`. Santé : `/healthz`.

Pour écouter hors loopback, définir `auth_token_env` et le secret dans cette variable d’environnement. Le client envoie alors `Authorization: Bearer <secret>`. Utiliser TLS via un reverse proxy et renseigner `allowed_origins` pour les clients navigateur. `*` est déconseillé.

## Racines multiples (et compatibilité)

L’ancienne option `base_dir` reste prise en charge comme racine unique nommée `default`; les clients existants n’ont pas à changer. Pour la configuration multi-racines, remplacer `base_dir` par `roots`, une liste de `{id,path,access?,include_files?,exclude_files?,allow_sensitive_files?}`, puis choisir `default_root` (omis : premier ID déclaré). `access` est un ensemble de permissions par racine, combiné en restriction avec `permissions` globales; ses champs omis valent `false`. Chaque racine reçoit son propre magasin, sa politique, son quota, son verrou d’I/O et son `.mcp-trash`. IDs stables, uniques (sans distinction de casse), alphanumériques avec `-` et `_`; IDs ambigus/réservés et racines/filesystem invalides sont refusés. Ne pas configurer `base_dir` en même temps que `roots`.

Tous les outils de fichier acceptent `root` (ID); son omission sélectionne `default_root`. `move_file` et `copy_file` sont confinés à ce même ID; `destination_root` différent est explicitement refusé. Les ressources `mcp-file:///chemin` utilisent également la racine par défaut; pour choisir une racine, employer `mcp-file:///@ID/chemin` (ex. `mcp-file:///@archive/reports/2026.txt`). Le segment `@ID` est une syntaxe réservée au sélecteur; les chemins et politiques restent relatifs à la racine choisie.

### Terminaison TLS avec Caddy

`Caddyfile.example` fournit un exemple de reverse proxy public avec HTTPS automatique et transfert MCP sans buffer. Garder le serveur MCP lié à `127.0.0.1:8080`; remplacer le nom de domaine par un domaine DNS pointant vers la machine. En exposition distante, activer également `auth_token_env` et configurer `allowed_origins` pour les clients navigateur. Ne définir `trusted_proxy_cidrs` que pour les adresses des proxys de confiance. Le limiteur Caddy est facultatif et nécessite une compilation personnalisée avec `github.com/mholt/caddy-ratelimit`; il complète, sans remplacer, la limitation intégrée `requests_per_minute`.

## Outils

- `read_file`: `path`, `offset`, `length`, `metadata_only`, `encoding` (`utf8` par défaut ou `base64`). La réponse inclut size, modtime UTC, SHA-256 complet et truncated; une lecture UTF-8 refuse le contenu non UTF-8. `length=0` utilise la borne max_file_bytes.
- `list_file`: `path` optionnel, `recursive` (faux par défaut), `limit` et `cursor` optionnels; résultat JSON `{entries,next_cursor}`. Le curseur opaque est signé et lié au chemin/options du listing; max_list_entries borne aussi une page.
- `write_file`: `path`, `content`, `encoding`, `overwrite` (faux par défaut), `create_parents` (faux par défaut). Écriture atomique en mode 0600.
- `create_directory`: `path`, `create_parents` (faux par défaut); crée des répertoires uniquement dans la racine, en mode 0700.
- `move_file` / `copy_file`: `source`, `destination`, `create_parents` (faux par défaut). Déplacement atomique sans remplacement; copie de fichiers réguliers uniquement, plafonnée par `max_file_bytes`, `max_stored_bytes` et `min_free_bytes`; destinations existantes refusées. Le déplacement exige `permissions.write` et `permissions.delete`; création/copie exigent `permissions.write`.
- `delete_file`: `path`; déplace les fichiers réguliers dans le répertoire privé `.mcp-trash` et renvoie un identifiant de restauration opaque. Aucun effacement permanent.
- `restore_file`: `restore_id`; restaure le fichier seulement si le chemin d’origine est libre (sans écrasement). Métadonnées horodatées et contrôle SHA-256; `.mcp-trash` est exclu du listing et des opérations utilisateur.

### Permissions d’opération

Les anciennes configurations conservent le comportement permissif historique : en l’absence de `permissions`, lecture, listing, écriture et suppression sont activés. Configurez-les indépendamment, par exemple pour un accès strictement consultatif :

```json
"read_only": true,
"permissions": {"read": true, "list": true, "write": false, "delete": false}
```

`read_only` doit être cohérent avec `permissions` : il refuse le démarrage si `write` ou `delete` vaut `true`. Les opérations désactivées répondent avec l’erreur MCP stable `PERMISSION_DENIED` et ne touchent pas aux fichiers.

Les chemins sont relatifs au dossier racine et utilisent `/`. Les chemins absolus, `..`, les liens symboliques et les fichiers spéciaux sont refusés. Les lectures/écritures sont bornées par `max_file_bytes` et les listings par `max_list_entries`.

## Confinement natif obligatoire

Le serveur se relance dans un bac à sable avant d’ouvrir le socket. Il refuse de démarrer si le mécanisme n’est pas disponible ; il n’existe pas de repli non confiné.

| OS | Mécanisme | Prérequis |
|---|---|---|
| Linux | Landlock LSM ABI 2+, `no_new_privs` | noyau 5.19+, Landlock actif |
| macOS | Seatbelt via `/usr/bin/sandbox-exec` | `sandbox-exec` disponible |
| Windows | AppContainer sans capabilities + ACL NTFS | Windows 10/Server 2016+, droits de modifier les ACL du dossier et de ses parents |

Sous Windows, le lanceur ajoute temporairement des ACE pour un SID AppContainer unique : traversée seule sur les parents et accès au dossier racine. Les droits sont hérités par les nouveaux fichiers. Des ACL existantes non héritables peuvent rendre certains fichiers inaccessibles (échec fermé voulu). Ne pas utiliser un compte administrateur et sauvegarder/tester les ACL avant production.

Ces mécanismes restreignent le système de fichiers, pas le réseau. Toute personne autorisée à appeler les outils peut modifier les fichiers du dossier : appliquer le principe du moindre privilège.

## Vérifications

```sh
go test ./...
go vet ./...
go build ./...
```

La CI compile et teste sur Ubuntu, macOS et Windows. Les tests unitaires couvrent le cycle de vie, les traversées et les liens symboliques ; le confinement réel doit également être testé sur la machine de déploiement.

## HTTP and resource limits

HTTP resource controls have bounded safe defaults and can be tuned in `config.example.json`: `max_request_body_bytes`, `read_timeout_seconds`, `read_header_timeout_seconds`, `write_timeout_seconds`, `idle_timeout_seconds`, `max_connections`, `max_sessions`, `session_timeout_seconds`, `requests_per_minute`, `rate_limit_burst`, `trusted_proxy_cidrs`, `max_concurrent_disk_ops`, `max_list_depth`, `max_list_work`, `min_free_bytes` and `max_stored_bytes`. Zero selects the documented default; invalid and negative values are rejected. Per-client throttling uses the TCP peer address unless it is in `trusted_proxy_cidrs`; only then may the first valid `X-Forwarded-For` address be used. The Streamable HTTP SDK owns session creation, protocol DELETE termination, and idle session closure. Disk operations are bounded, list walks honor cancellation/depth/work limits, and writes reject quota/free-space overcommit; free-space reservation is best-effort against concurrent external writers.


## Structured security audit

File-tool requests are emitted as one JSON object per line to stderr by default. Set `audit_file` to an append-only log path to use a file; the server creates/forces it to mode 0600 and fails startup if it cannot open it. Events include UTC timestamp, operation, request ID, peer address, a process-keyed caller token fingerprint, relative path, outcome/error code, and byte count where available. Raw bearer tokens, file content, base64, and host absolute paths are not logged.

### Métadonnées et recherche bornée

- `stat_file`: `path`, `hash` facultatif. Renvoie taille, mode, modifié en UTC et, si demandé, SHA-256 limité à `max_file_bytes` (champ `hash_truncated` indique un fichier plus grand).
- `search_files`: `path` (racine facultative), motif glob `pattern` (nom de fichier ou chemin relatif), `limit` optionnel. Respecte `max_list_depth`, `max_list_work` et `max_list_entries`; aucun curseur de page n'est émis.
- `search_content`: `path` (racine facultative), chaîne littérale UTF-8 `query`, `limit`, `context_bytes` (0–512). Les fichiers binaires sont ignorés; aucun motif regex n'est accepté. Le nombre de fichiers lus, la profondeur et le travail sont bornés; chaque fichier est plafonné à 1 Mio (ou `max_file_bytes` si plus petit), et les fichiers dépassant cette limite sont ignorés avec `truncated=true`.

`stat_file` et `search_content` exigent `permissions.read`; `search_files` exige `permissions.list`. Ces outils sont en lecture seule et produisent des événements d'audit.

### Ressources MCP en lecture seule

Le serveur publie un modèle `mcp-file:///{+path}` et accepte uniquement des URI `mcp-file:///...` locales. Le chemin est relatif à `default_root` ou à l’ID sélectionné; les segments sont séparés par `/` et percent-encodés individuellement (par exemple `notes/été.txt` devient `mcp-file:///notes/%C3%A9t%C3%A9.txt`). Hôtes, chemins absolus, `..`, requêtes et fragments sont refusés. La lecture suit `permissions.read`, les limites `max_file_bytes` et `max_concurrent_disk_ops`, vérifie les liens symboliques et ne retourne que des fichiers réguliers. L’UTF-8 est fourni en texte, les octets non UTF-8 comme blob MCP; le MIME est détecté par extension, sinon `application/octet-stream`. Les appels sont audités sans contenu.


### Politique globale des fichiers

Par défaut, toutes les opérations fichiers et ressources refusent `.git` (à toute profondeur), `.env` et ses variantes, clés privées/certificats (`*.pem`, `*.key`, `id_*` usuels), fichiers de credentials et noms contenant `secret` ou `token`. `include_files` est une liste facultative de globs relatifs slash; lorsqu’elle est présente, seuls les chemins correspondants sont exposés. `exclude_files` ajoute des refus et reste prioritaire sur l’inclusion. Les motifs utilisent `*`, `?`, classes de caractères et `**` comme segment complet pour zéro ou plusieurs segments; motifs absolus, `..`, antislash et motifs invalides sont rejetés.

`allow_sensitive_files: true` désactive uniquement les exclusions intégrées pour les opérateurs qui doivent explicitement autoriser ces noms; les règles `exclude_files`, l’inclusion, le confinement, les permissions et les contrôles de liens/traversées restent actifs. Cette option est volontairement explicite et ne contourne aucun autre contrôle de sécurité.


### Métriques Prometheus (facultatif)

Désactivées par défaut (`metrics.enabled: false`). Pour activer, configurez `metrics: {"enabled": true, "listen": "127.0.0.1:9090"}`; un écouteur dédié publie `GET /metrics`, indépendant de `/mcp`. La configuration refuse une adresse non loopback : pour une collecte distante, placez un proxy authentifié sur la machine locale plutôt que d’exposer ce port. Les métriques HTTP ne portent que des compteurs globaux et une durée cumulée; aucune étiquette n’inclut chemin, adresse cliente, contenu, jeton ou chemin racine. Elles ne donnent aucun accès MCP et n’héritent pas de l’authentification MCP; l’exposition publique est donc déconseillée. Délais courts et taille d’en-tête bornée sont appliqués à ce serveur.
