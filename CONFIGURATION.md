# Configuration

La configuration est un unique objet JSON. Les champs inconnus et toute valeur JSON après cet objet sont refusés. Voir [`config.example.json`](config.example.json) pour un exemple multi-racines. Les champs absents ou à `0` suivent les règles ci-dessous. Avec `-stdio`, les paramètres HTTP ci-dessous ne sont pas utilisés et les métriques restent désactivées, même si `metrics.enabled` vaut `true`. Les paramètres communs aux opérations fichiers, notamment `max_file_bytes`, `max_list_entries`, `max_concurrent_disk_ops`, `max_list_depth`, `max_list_work` et les quotas disque, restent applicables.

## Écoute, accès et permissions

| Champ | Valeur / défaut | Description et validation |
|---|---|---|
| `listen` | `127.0.0.1:8080` | Adresse `hôte:port`; port numérique de 0 à 65535. Hors loopback, un jeton non vide est obligatoire. Seule une adresse IP loopback explicite est reconnue comme loopback; un nom DNS est traité comme distant. |
| `auth_token_env` | chaîne vide | Nom de la variable d’environnement contenant le jeton Bearer. Une variable absente ou vide est tolérée uniquement avec une écoute loopback. Le jeton protège `/mcp`, pas `/healthz`. |
| `allowed_origins` | `[]` | Liste de chaînes comparées exactement à l’en-tête `Origin` des requêtes `/mcp`; chaque valeur doit commencer par `http://` ou `https://`, mais la validation ne vérifie pas davantage sa syntaxe. `*` est accepté mais déconseillé. Une liste vide refuse les requêtes portant `Origin`; les requêtes sans cet en-tête ne sont pas concernées. |
| `permissions` | `{read:true,list:true,write:true,delete:true}` si absent | Permissions globales booléennes. Si l’objet est fourni, chaque champ omis vaut `false`. Les permissions par racine ne peuvent que restreindre ces droits. |
| `read_only` | `false` | Si `true`, le démarrage est refusé dès que `permissions.write` ou `permissions.delete` vaut `true`. Configurer explicitement ces deux permissions à `false`. |
| `roots` | absent | Tableau de `{id,path,access?,include_files?,exclude_files?,allow_sensitive_files?}`. Chaque `path` doit être absolu, exister, désigner un répertoire et ne pas être une racine du système de fichiers. Les chemins physiques résolus doivent être distincts. Incompatible avec `base_dir`. |
| `default_root` | premier ID de `roots` | Racine utilisée lorsqu’un outil omet `root`. Doit correspondre exactement à un ID configuré, casse comprise. Sans `roots`, l’ID de `base_dir` est `default`. |
| `base_dir` | absent | Mode historique à racine unique. Chemin absolu vers un répertoire existant, différent de la racine du système de fichiers. Incompatible avec `roots`. Les politiques globales s’appliquent à cette racine. |
| `access` (dans une racine) | absent | Permissions booléennes par racine. Si l’objet est fourni, les champs omis valent `false`. Les droits effectifs sont l’intersection de `permissions` et de `access`. |

Les IDs de racine ne peuvent contenir que lettres ASCII, chiffres, `-` et `_`; ils ne peuvent pas commencer par `.`. Les IDs réservés et les doublons sans distinction de casse sont rejetés. En revanche, la sélection par `root` et `default_root` est sensible à la casse.

## Politiques de fichiers

`include_files` et `exclude_files` sont des tableaux de motifs glob relatifs séparés par `/`. En mode `base_dir`, ils se configurent au niveau supérieur; en mode `roots`, ils se configurent pour chaque racine. Syntaxe acceptée : `*`, `?`, classes de caractères comme `[a-z]`, et `**` comme segment complet pour zéro ou plusieurs segments. Les motifs vides, absolus, invalides, avec `..` ou antislash sont refusés. Les exclusions (y compris les exclusions intégrées de fichiers sensibles) prévalent sur les inclusions. Avec une inclusion, les répertoires parents nécessaires pour atteindre un chemin inclus restent traversables et peuvent apparaître dans les listings.

`allow_sensitive_files: true` désactive uniquement les exclusions intégrées de noms sensibles. Les exclusions configurées, les inclusions, les permissions, le confinement et les contrôles de liens symboliques/traversée restent actifs. En mode `roots`, les politiques globales non vides (ou `allow_sensitive_files: true` au niveau supérieur) sont refusées : configurez-les dans chaque racine.

Les exclusions intégrées couvrent notamment `.git` à toute profondeur; `.env` et ses variantes; les extensions de clés/certificats privés (`.pem`, `.key`, `.p12`, `.pfx`, `.keystore`, `.ppk`, `.asc`, `.priv`, `.private`); les noms de clés privés usuels (`id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519` et variantes); les fichiers d’identifiants connus (`authorized_keys`, `known_hosts`, `.netrc`, `.npmrc`, `.pypirc`, `credentials` et variantes); et tout nom contenant `secret` ou `token`.

## Limites et délais

| Champ | Défaut si absent / `0` | Valeurs admises et effet |
|---|---:|---|
| `max_file_bytes` | 10 MiB | Entier de 1 octet à 1 GiB; borne lectures, écritures, copies et ressources MCP. |
| `max_list_entries` | 1000 | Entier de 1 à 100000; plafond d’entrées/résultats et valeur par défaut des limites d’outils. Pour un listing, plafonne aussi le total collecté, toutes pages confondues : les entrées supplémentaires ne sont pas accessibles par pagination. |
| `max_request_body_bytes` | 4 MiB | Entier de 1 KiB à 64 MiB; taille maximale du corps HTTP. |
| `read_timeout_seconds` | 30 s | Entier positif; délai maximal de lecture de la requête HTTP. |
| `read_header_timeout_seconds` | 10 s | Entier positif; délai maximal de lecture des en-têtes HTTP. |
| `write_timeout_seconds` | 60 s | Entier positif; délai d’écriture de la réponse HTTP. Tenir compte des flux longs et des délais du proxy. |
| `idle_timeout_seconds` | 120 s | Entier positif; délai d’inactivité des connexions HTTP persistantes. |
| `max_connections` | 128 | Entier positif; nombre maximal de connexions TCP simultanées acceptées. |
| `max_sessions` | 128 | Entier positif; limite d’admission des sessions MCP actives/nouvelles. |
| `session_timeout_seconds` | 900 s | Entier positif; délai d’inactivité des sessions appliqué par le SDK. |
| `requests_per_minute` | 120 | Entier positif; limite intégrée de requêtes par client. |
| `rate_limit_burst` | 30 | Entier positif; capacité de rafale du limiteur. |
| `trusted_proxy_cidrs` | `[]` | Tableau de CIDR valides. Seuls les pairs TCP appartenant à ces réseaux peuvent utiliser la première adresse valide de `X-Forwarded-For` pour le calcul du client. Ne déclarer que des proxys de confiance. |
| `max_concurrent_disk_ops` | 8 | Entier positif; opérations disque simultanées par racine. |
| `max_list_depth` | 16 | Entier positif; profondeur maximale des listings et recherches. |
| `max_list_work` | 10000 | Entier positif; nombre maximal d’entrées examinées lors d’un parcours de listing/recherche. |
| `min_free_bytes` | `0` (désactivé) | Entier supérieur ou égal à zéro. Avant écriture/copie, vérifie que l’espace libre estimé après l’opération reste au moins égal à cette valeur. Vérification non atomique. |
| `max_stored_bytes` | `0` (désactivé) | Entier supérieur ou égal à zéro. Plafond estimé des octets stockés par racine; vérifié avant écriture/copie, sans réservation atomique. Des opérations concurrentes peuvent le dépasser. Les fichiers de la corbeille `.mcp-trash` sont inclus dans le calcul. |

Pour les paramètres numériques de ressources avec un défaut indiqué, `0` sélectionne ce défaut et les valeurs négatives sont refusées. Exception : `min_free_bytes` et `max_stored_bytes` utilisent `0` pour désactiver le contrôle. Ces réglages sont globaux et appliqués indépendamment à chaque racine.

## Audit et métriques

| Champ | Défaut | Description et valeurs possibles |
|---|---|---|
| `audit_file` | `""` | Vide : événements d’audit JSON Lines sur `stderr`. Sinon, chemin du fichier ouvert en ajout et forcé en mode `0600`; le démarrage échoue s’il ne peut être ouvert. |
| `metrics.enabled` | `false` | Booléen; active un serveur HTTP distinct pour les métriques Prometheus. |
| `metrics.listen` | `127.0.0.1:9090` lorsque les métriques sont activées | Adresse `hôte:port` devant utiliser une adresse IP loopback explicite. Les adresses non loopback sont refusées. `GET /metrics` est distinct de MCP et n’est pas protégé par son authentification. |

Les champs globaux `include_files`, `exclude_files` et `allow_sensitive_files` ne sont utilisables qu’avec `base_dir`; avec `roots`, configurez-les sur chaque racine. Le limiteur de requêtes intégré ne s’applique pas au listener de métriques.

## Exemple

```json
{
  "listen": "127.0.0.1:8080",
  "auth_token_env": "MCP_FILE_TOKEN",
  "max_file_bytes": 10485760,
  "permissions": {
    "read": true,
    "list": true,
    "write": false,
    "delete": false
  },
  "roots": [
    {
      "id": "shared",
      "path": "/srv/shared",
      "access": {
        "read": true,
        "list": true,
        "write": true,
        "delete": true
      },
      "include_files": ["projects/**"],
      "exclude_files": ["projects/private/**"]
    }
  ],
  "default_root": "shared",
  "metrics": {
    "enabled": false,
    "listen": "127.0.0.1:9090"
  }
}
```

Dans cet exemple, les permissions globales restent restrictives : même si `access.write` et `access.delete` valent `true`, les permissions effectives pour ces opérations restent `false`.
