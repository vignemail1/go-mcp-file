# go-mcp-file

Serveur **MCP Streamable HTTP en Go** exposant les fichiers de dossiers configurés, avec onze outils : `read_file`, `list_file`, `stat_file`, `search_files`, `search_content`, `write_file`, `create_directory`, `move_file`, `copy_file`, `delete_file` et `restore_file`. Il fournit aussi une ressource MCP en lecture seule `mcp-file:///...`.

## Démarrage

Go 1.25+ est requis.

```sh
cp config.example.json config.json
# Configurer roots: chaque path est absolu, existant et différent de la racine.
go run . -config config.json
```

Pour le transport stdio (lancement par un client MCP local), utiliser `go run . -stdio -config config.json`. Dans ce mode, seuls stdin/stdout portent le protocole MCP; les logs et l’audit restent sur stderr. Le listener HTTP, ses en-têtes/authentification et les métriques HTTP ne sont pas utilisés. Les réglages HTTP invalides/inapplicables sont ignorés; les métriques sont désactivées même si `metrics.enabled` est vrai. Seuls les réglages de limites utiles aux opérations fichiers (dont `max_concurrent_disk_ops`, `max_list_depth` et `max_list_work`) s’appliquent.

Endpoint MCP HTTP par défaut : `http://127.0.0.1:8080/mcp`. Santé : `/healthz` (réponse `ok`, non authentifiée).

Pour écouter hors loopback, définir `auth_token_env` et le secret dans cette variable d’environnement. Le client envoie alors `Authorization: Bearer <secret>` sur `/mcp`. L’endpoint `/healthz` reste public : filtrer son accès au niveau réseau/proxy si nécessaire. Utiliser TLS via un reverse proxy et renseigner `allowed_origins` pour les clients navigateur. `*` est déconseillé.

## Racines multiples (et compatibilité)

L’ancienne option `base_dir` reste prise en charge comme racine unique nommée `default`; les clients existants n’ont pas à changer. Pour la configuration multi-racines, remplacer `base_dir` par `roots`, une liste de `{id,path,access?,include_files?,exclude_files?,allow_sensitive_files?}`, puis choisir `default_root` (omis : premier ID déclaré). `access`, lorsqu’il est défini, est un ensemble de permissions par racine combiné en restriction avec `permissions` globales; ses champs omis valent `false`. Si `access` est absent, les permissions globales s’appliquent sans restriction supplémentaire. Chaque racine reçoit son propre magasin, sa politique, son quota, son verrou d’I/O et son `.mcp-trash`. IDs stables, uniques (sans distinction de casse), alphanumériques avec `-` et `_`; IDs ambigus/réservés et racines/filesystem invalides sont refusés. Ne pas configurer `base_dir` en même temps que `roots`.

Tous les outils de fichier acceptent `root` (ID); son omission sélectionne `default_root`. Les IDs sont sans distinction de casse pour détecter les doublons, mais doivent être fournis avec leur casse exacte lorsqu’ils sont référencés. `move_file` et `copy_file` sont confinés à ce même ID; `destination_root` différent est explicitement refusé. Les ressources `mcp-file:///chemin` utilisent également la racine par défaut; pour choisir une racine, employer `mcp-file:///@ID/chemin` (ex. `mcp-file:///@archive/reports/2026.txt`). Le segment `@ID` est une syntaxe réservée au sélecteur; les chemins et politiques restent relatifs à la racine choisie.

## Configuration

La configuration est un unique objet JSON. Les champs inconnus sont refusés; une deuxième valeur JSON après l’objet est également une erreur. `config.example.json` montre un exemple multi-racines.

Pour les valeurs possibles, les défauts et les règles de validation de chaque champ, consulter la [référence complète de configuration](CONFIGURATION.md). Le mode stdio ignore les paramètres exclusivement HTTP et désactive les métriques.

### Terminaison TLS avec Caddy

`Caddyfile.example` fournit un exemple de reverse proxy public avec HTTPS automatique et transfert MCP sans buffer. Garder le serveur MCP lié à `127.0.0.1:8080`; remplacer le nom de domaine par un domaine DNS pointant vers la machine. En exposition distante, activer également `auth_token_env` et configurer `allowed_origins` pour les clients navigateur. Ne définir `trusted_proxy_cidrs` que pour les adresses des proxys de confiance. Le limiteur Caddy est facultatif et nécessite une compilation personnalisée avec `github.com/mholt/caddy-ratelimit`; il complète, sans remplacer, la limitation intégrée `requests_per_minute`.

## Outils

- `read_file`: `path`, `offset` (octets, 0 par défaut), `length` (octets, 0 = jusqu’à la limite permise), `metadata_only` (faux par défaut) et `encoding` (`utf8` par défaut ou `base64`). La réponse JSON inclut taille, modtime UTC, SHA-256 du fichier entier, nombre d’octets renvoyés et indicateur `truncated`; une lecture UTF-8 refuse une plage non UTF-8.
- `list_file`: `path` optionnel (racine si omis), `recursive` (faux par défaut), `limit` (par défaut `max_list_entries`) et `cursor` optionnels; résultat JSON `{entries,next_cursor}`. Le curseur opaque est signé et lié au chemin/options du listing. `max_list_entries` plafonne aussi le nombre total d’entrées collectées pour une requête, y compris les pages suivantes : au-delà, les entrées restantes ne sont pas accessibles par pagination (le résultat ne signale pas ce plafonnement).
- `write_file`: `path`, `content`, `encoding` (`utf8` par défaut ou `base64`), `overwrite` (faux par défaut), `create_parents` (faux par défaut), `expected_sha256` optionnel. Ce dernier exige `overwrite=true` et un fichier existant; le SHA-256 actuel est vérifié avant l’écriture et doit correspondre à la valeur hexadécimale de 64 caractères fournie (comparaison insensible à la casse). Ce contrôle n’est pas une primitive compare-and-swap atomique face aux écritures concurrentes. Écriture atomique en mode 0600.
- `create_directory`: `path`, `create_parents` (faux par défaut); crée des répertoires uniquement dans la racine, en mode 0700.
- `move_file` / `copy_file`: `source`, `destination`, `create_parents` (faux par défaut). Déplacement atomique sans remplacement; copie de fichiers réguliers uniquement, plafonnée par `max_file_bytes`, `max_stored_bytes` et `min_free_bytes`; destinations existantes refusées. Le déplacement exige `permissions.write` et `permissions.delete`; création/copie exigent `permissions.write`. Les contrôles de quotas sont des vérifications préalables, non des réservations atomiques.
- `delete_file`: `path`; copie le fichier régulier et ses métadonnées dans le répertoire privé `.mcp-trash`, puis supprime l’original et renvoie un identifiant de restauration opaque. La copie temporaire peut nécessiter de l’espace disque supplémentaire; aucun effacement permanent via cet outil.
- `restore_file`: `restore_id`; requiert `permissions.write` et restaure le fichier seulement si le chemin d’origine est libre (sans écrasement). Métadonnées horodatées et contrôle SHA-256; `.mcp-trash` est exclu du listing et des opérations utilisateur.

### Permissions d’opération

Les anciennes configurations conservent le comportement permissif historique : en l’absence de `permissions`, lecture, listing, écriture et suppression sont activés. Configurez-les indépendamment, par exemple pour un accès strictement consultatif (extrait à intégrer dans l’objet JSON de configuration) :

```json
"read_only": true,
"permissions": {"read": true, "list": true, "write": false, "delete": false}
```

`read_only` doit être cohérent avec `permissions` : il refuse le démarrage si `write` ou `delete` vaut `true`. Les opérations désactivées répondent avec l’erreur MCP stable `PERMISSION_DENIED` et ne touchent pas aux fichiers.

Les chemins sont relatifs au dossier racine et utilisent `/`. Les chemins absolus, les liens symboliques et les chemins qui sortent de la racine sont refusés; les composants `..` sont normalisés tant que le résultat reste confiné (les URI de ressources refusent tout segment `..`). Les opérations directes de fichier refusent les fichiers spéciaux. Les lectures/écritures sont bornées par `max_file_bytes`; les listings et recherches sont bornés par `max_list_entries`, `max_list_depth` et `max_list_work`. Les listings et `search_files` peuvent toutefois présenter des entrées non régulières avant qu’une opération directe sur celles-ci ne soit refusée.

## Confinement natif obligatoire

Le serveur se relance dans un bac à sable avant d’ouvrir le socket. Il refuse de démarrer si le mécanisme n’est pas disponible ; il n’existe pas de repli non confiné.

| OS | Mécanisme | Prérequis |
|---|---|---|
| Linux | Landlock LSM ABI 2+, `no_new_privs` | noyau 5.19+, Landlock actif |
| macOS | Seatbelt via `/usr/bin/sandbox-exec` | `sandbox-exec` disponible |
| Windows | AppContainer sans capabilities + ACL NTFS | Windows 10/Server 2016+, droits de modifier les ACL du dossier et de ses parents |

Sous Windows, le lanceur ajoute temporairement des ACE pour un SID AppContainer unique : traversée seule sur les parents et accès au dossier racine. Les droits sont hérités par les nouveaux fichiers. Des ACL existantes non héritables peuvent rendre certains fichiers inaccessibles (échec fermé voulu). Ne pas utiliser un compte administrateur et sauvegarder/tester les ACL avant production.

Ces mécanismes restreignent le système de fichiers, pas le réseau. Toute personne autorisée à appeler les outils peut modifier les fichiers des dossiers configurés : appliquer le principe du moindre privilège. Les profils de confinement sont configurés pour toutes les racines, avec les permissions effectives de chacune.

## Vérifications

```sh
go test ./...
go vet ./...
go build ./...
```

La CI compile et teste sur Ubuntu, macOS et Windows. Les tests unitaires couvrent le cycle de vie, les traversées et les liens symboliques ; le confinement réel doit également être testé sur la machine de déploiement.

## Limites HTTP et ressources

Les contrôles de ressources ont des valeurs par défaut sûres et se règlent dans `config.example.json`; voir aussi [la référence de configuration](CONFIGURATION.md). Pour les réglages numériques de ressources, zéro sélectionne la valeur par défaut, sauf `min_free_bytes` et `max_stored_bytes` où zéro désactive le contrôle. Les valeurs négatives sont rejetées. Le limiteur par client utilise l’adresse du pair TCP, sauf si celui-ci appartient à `trusted_proxy_cidrs`; dans ce cas seulement, la première adresse valide de `X-Forwarded-For` peut être utilisée. Le SDK Streamable HTTP gère la création de session, sa terminaison protocolaire DELETE et la fermeture des sessions inactives. Les opérations disque sont bornées; les parcours de liste/recherche respectent annulation, profondeur et budget de travail. Les quotas sont vérifiés avant l’écriture/la copie, sans réservation atomique : des opérations concurrentes peuvent dépasser `max_stored_bytes`; la vérification de l’espace libre est également best-effort face aux écritures externes concurrentes. Pour les flux de longue durée derrière un proxy, vérifiez que `write_timeout_seconds` du serveur et les délais du proxy sont compatibles.


## Journal d’audit de sécurité structuré

Les requêtes d’outils fichier produisent par défaut un objet JSON par ligne sur `stderr`. Définir `audit_file` avec un chemin de journal append-only pour utiliser un fichier; le serveur le crée/force en mode `0600` et échoue au démarrage s’il ne peut l’ouvrir. Les événements comprennent l’horodatage UTC, l’opération, l’identifiant de requête, l’adresse du pair lorsqu’elle est disponible, une empreinte du jeton appelant propre au processus, un chemin/identifiant, le résultat/code erreur et le nombre d’octets le cas échéant. Pour `restore_file`, le champ de chemin contient l’identifiant opaque de restauration et non le chemin restauré; l’adresse cliente n’est pas renseignée. Les jetons Bearer bruts, le contenu des fichiers, le base64 et les chemins absolus hôtes ne sont pas journalisés.

### Métadonnées et recherche bornée

- `stat_file`: `path`, `hash` (booléen, faux par défaut). Renvoie taille, mode, date de modification UTC et, si demandé, SHA-256; si le fichier dépasse `max_file_bytes`, le hash est limité à cette taille et `hash_truncated` le signale.
- `search_files`: `path` (répertoire de départ, racine par défaut), motif glob `pattern` (nom d’entrée ou chemin relatif), `limit` optionnel (par défaut `max_list_entries`). Respecte `max_list_depth`, `max_list_work` et `max_list_entries`; renvoie `{results,truncated,scanned}` sans curseur. Le motif utilise les règles glob du système de fichiers et accepte notamment `*`, `?` et classes; les résultats sont triés par chemin. Les entrées non répertoires, y compris les fichiers spéciaux, peuvent apparaître; une opération directe peut ensuite les refuser.
- `search_content`: `path` (répertoire de départ, racine par défaut), chaîne littérale UTF-8 `query`, `limit` (par défaut `max_list_entries`), `context_bytes` (0–512). Les fichiers binaires sont ignorés; aucun motif regex n'est accepté. Renvoie `{results,truncated,scanned}`; chaque résultat donne le chemin, le numéro de ligne, la première occurrence de la chaîne sur cette ligne et son contexte. Le nombre de fichiers lus, la profondeur et le travail sont bornés; chaque fichier est plafonné à 1 Mio (ou `max_file_bytes` si plus petit), et les fichiers dépassant cette limite sont ignorés avec `truncated=true`.

`stat_file` et `search_content` exigent `permissions.read`; `search_files` exige `permissions.list`. Ces outils sont en lecture seule et produisent des événements d’audit.

### Ressources MCP en lecture seule

Le serveur publie un modèle `mcp-file:///{+path}` et accepte uniquement des URI `mcp-file:///...` locales. Le chemin est relatif à `default_root` ou à l’ID sélectionné; les segments sont séparés par `/` et percent-encodés individuellement (par exemple `notes/été.txt` devient `mcp-file:///notes/%C3%A9t%C3%A9.txt`). Hôtes, chemins absolus, segments `.`/`..`, requêtes et fragments sont refusés. La lecture suit `permissions.read`, les limites `max_file_bytes` et `max_concurrent_disk_ops`, vérifie les liens symboliques et ne retourne que des fichiers réguliers. L’UTF-8 est fourni en texte, les octets non UTF-8 comme blob MCP; le MIME est détecté d’abord par extension puis par contenu (type générique selon la détection). Les appels sont audités sans contenu.


### Politique globale des fichiers

Par défaut, toutes les opérations fichiers et ressources refusent `.git` (à toute profondeur), `.env` et ses variantes, clés privées/certificats (`*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.keystore`, `*.ppk`, `*.asc`, `*.priv`, `*.private`, clés `id_rsa`/`id_dsa`/`id_ecdsa`/`id_ed25519` et variantes), fichiers de credentials connus (`authorized_keys`, `known_hosts`, `.netrc`, `.npmrc`, `.pypirc`, `credentials` et variantes) et noms contenant `secret` ou `token`. `include_files` est une liste facultative de globs relatifs slash; lorsqu’elle est présente, seuls les chemins correspondants sont exposés. Les répertoires parents nécessaires à un chemin inclus restent traversables et peuvent apparaître en listing. `exclude_files` ajoute des refus et reste prioritaire sur l’inclusion. Les motifs utilisent `*`, `?`, classes de caractères et `**` comme segment complet pour zéro ou plusieurs segments; motifs absolus, `..`, antislash et motifs invalides sont rejetés.

`allow_sensitive_files: true` désactive uniquement les exclusions intégrées pour les opérateurs qui doivent explicitement autoriser ces noms; les règles `exclude_files`, l’inclusion, le confinement, les permissions et les contrôles de liens/traversées restent actifs. Cette option est volontairement explicite et ne contourne aucun autre contrôle de sécurité.


### Métriques Prometheus (facultatives)

Désactivées par défaut (`metrics.enabled: false`). Pour les activer, configurez `metrics: {"enabled": true, "listen": "127.0.0.1:9090"}`; un écouteur dédié publie `GET /metrics`, indépendant de `/mcp`. La configuration refuse une adresse non loopback : pour une collecte distante, placez un proxy authentifié sur la machine locale plutôt que d’exposer ce port. Les métriques HTTP ne portent que des compteurs globaux et une durée cumulée; aucune étiquette n’inclut chemin, adresse cliente, contenu, jeton ou chemin racine. Elles ne donnent aucun accès MCP et n’héritent pas de l’authentification MCP; l’exposition publique est donc déconseillée. Des délais courts et une taille d’en-tête bornée sont appliqués à ce serveur.
