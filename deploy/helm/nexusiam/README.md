# NexusIAM Helm chart

Packages `deploy/k8s/*.yaml` as a Helm chart: the Spring Boot authorization server, the
React console, the nginx gateway, an optional bundled MySQL/Redis pair, Ingress and the
three NetworkPolicies.

`deploy/k8s/` remains the reference: the chart must render the same objects for the same
values. If you change one, change the other.

## Requirements

| Requirement | Why |
| --- | --- |
| Helm 3.x | `values.schema.json` validation and `autoscaling/v2` rendering |
| Kubernetes >= 1.23 | `autoscaling/v2` is GA there; the chart declares it as `kubeVersion` |
| StorageClass that can provision `ReadWriteMany` | the server PVC requests RWX and names no storage class |
| Ingress controller (nginx by default) | the shipped annotations and the wildcard rule are ingress-nginx specific |
| cert-manager (optional) | only if `ingress.tls.clusterIssuer` is left set |
| Namespace with `pod-security.kubernetes.io/enforce: restricted` | the workloads assume `restricted`; the chart does not create the namespace by default |

## Install

```bash
kubectl create namespace nexusiam
kubectl label namespace nexusiam \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/warn=restricted

helm install nexusiam deploy/helm/nexusiam -n nexusiam \
  --set config.baseUrl=https://iam.example.com \
  --set ingress.host=iam.example.com \
  --set secrets.masterKey="$MASTER_KEY" \
  --set secrets.bootstrapAdminPassword="$ADMIN_PASSWORD" \
  --set secrets.datasourcePassword="$DB_PASSWORD"
```

`MASTER_KEY` must be stable across installs: `openssl rand -hex 32`, then store it. The
chart never generates one — a value that changes on upgrade makes existing ciphertext
unreadable, and leaving it empty makes every replica invent its own KEK, which shows up
as intermittent decryption failures.

Check what would be created first:

```bash
helm lint deploy/helm/nexusiam
helm template nexusiam deploy/helm/nexusiam -n nexusiam
```

## Values

Only the knobs you are likely to touch are listed; `values.yaml` documents each one.

### Images

| Key | Default | Purpose |
| --- | --- | --- |
| `image.registry` | `""` | prefix for every image (private mirror / air-gapped) |
| `image.tag` | `""` → `Chart.appVersion` | tag for server, console and docs, and the `app.kubernetes.io/version` label |
| `image.<component>.repository` / `.tag` | see `values.yaml` | per-image override |
| `image.pullPolicy` | `IfNotPresent` | requires numeric tags; `latest` plus `IfNotPresent` pins a node to its first cache |
| `imagePullSecrets` | `[]` | needed for a private registry |

Air-gapped:

```bash
helm upgrade --install nexusiam ./nexusiam -n nexusiam \
  --set image.registry=harbor.internal/mirror \
  --set imagePullSecrets[0].name=harbor-pull
```

### Public address and TLS

| Key | Default | Notes |
| --- | --- | --- |
| `config.baseUrl` | `https://iam.example.com` | issuer, SAML EntityID, all callbacks |
| `config.frontendLoginUrl`, `frontendConsoleUrl`, `corsAllowedOrigins`, `webauthnRpId` | `""` | derived from `baseUrl` |
| `config.sessionCookieSecure` | `"true"` | must be false only if `baseUrl` is http |
| `config.sessionCookieDomain` | `""` | bare hostname, no leading dot |
| `ingress.enabled`, `ingress.host`, `ingress.wildcard.enabled` | true, `iam.example.com`, true | wildcard carries tenant sub-domains |
| `ingress.tls.enabled`, `.secretName`, `.clusterIssuer` | true, `nexusiam-tls`, `letsencrypt-prod` | empty `clusterIssuer` omits the annotation |

### Datastore

`datastore.bundled=true` deploys the MySQL StatefulSet and the Redis Deployment and points
`SPRING_DATASOURCE_URL` / `SPRING_DATA_REDIS_HOST` at them. Set it to `false` for managed
instances — the Kubernetes equivalent of `docker compose -f docker-compose-external-db.yml`:

```bash
helm upgrade --install nexusiam ./nexusiam -n nexusiam \
  --set datastore.bundled=false \
  --set external.database.host=mysql.internal \
  --set external.redis.host=redis.internal \
  --set secrets.datasourceUsername=nexus \
  --set secrets.datasourcePassword='...'
```

The JDBC URL never carries `createDatabaseIfNotExist`, so create the schema and the
account first. Alternatively set `external.database.url` to supply the whole string, or
`config.datasourceUrl` to override the rendered key outright.

The bundled Redis sets no password and keeps no AOF (`--appendonly no` plus an emptyDir),
matching the manifests: it is a session/cache store, rebuildable from MySQL. Restrict it
with the rendered NetworkPolicy or bring your own.

### Server workload

| Key | Default | Notes |
| --- | --- | --- |
| `server.replicas` | 2 | ignored when autoscaling is on |
| `server.autoscaling.{enabled,minReplicas,maxReplicas,targetCPUUtilizationPercentage,targetMemoryUtilizationPercentage}` | true, 2, 6, 70, 80 | |
| `server.pdb.minAvailable` | 1 | |
| `server.resources` | 500m/1Gi requests, 2/2Gi limits | |
| `server.persistence.{enabled,size,accessModes,storageClassName,claimName}` | true, 10Gi, `[ReadWriteMany]`, null, `""` | null storage class = cluster default; set `claimName` to bind an existing PVC |
| `server.startupProbe.failureThreshold` | 120 | 10-minute budget: schema scripts run before the port binds |
| `server.preStopSleepSeconds` | 10 | prevents 502s during a roll |
| `server.rollOnConfigChange` | true | ConfigMap checksum on the pod template |
| `server.extraEnv`, `extraEnvFrom`, `extraVolumes`, `extraVolumeMounts`, `nodeSelector`, `tolerations`, `affinity`, `topologySpreadConstraints` | empty | |

If your default StorageClass cannot do RWX the server pods stay `Pending`. Either name an
RWX-capable class, or switch to object storage:

```bash
--set config.storageType=s3 --set server.persistence.enabled=false \
--set config.s3Endpoint=... --set config.s3PathStyleAccess=false \
--set secrets.s3AccessKey=... --set secrets.s3SecretKey=...
```

### Secrets managed elsewhere

```bash
--set secrets.existingSecret=nexusiam-externals --set secrets.create=false
```

That Secret must contain `SPRING_DATASOURCE_USERNAME`, `SPRING_DATASOURCE_PASSWORD`,
`SPRING_DATA_REDIS_PASSWORD`, `NEXUSIAM_MASTER_KEY`, `BOOTSTRAP_ADMIN_PASSWORD`,
`MAIL_USERNAME`, `MAIL_PASSWORD`, `S3_ACCESS_KEY`, `S3_SECRET_KEY` (and
`MYSQL_ROOT_PASSWORD` while the bundled MySQL is deployed). A missing key is not an
error; the container simply never receives that variable.

### Documentation site

`docs.enabled=false` by default, because `deploy/k8s/` does not deploy the docs site and
the gateway has no `/docs` location. Enabling it adds a Deployment plus a ClusterIP
Service for `devloom0/nexusiam-docs`. Exposing it takes work on your side: add an Ingress
rule (or a LoadBalancer Service) of your own, and with `networkPolicy.denyIngress.enabled`
no allow policy covers the docs pod, so even in-cluster traffic is dropped until you add
one — `kubectl port-forward` still reaches it because that path bypasses NetworkPolicy.

## Upgrades

```bash
helm upgrade nexusiam ./nexusiam -n nexusiam
```

* `server.rollOnConfigChange` restarts the server when ConfigMap content changes.
* Chart and `secrets.*` defaults carry public passwords; an upgrade will happily re-apply
  them over values you rotated out-of-band. Keep them in your values file.
* `helm uninstall` deletes the Secret **and** the PVC, so the KEK and everything encrypted
  with it go with it. Protect the volume beforehand with
  `kubectl -n nexusiam annotate pvc nexusiam-server-data helm.sh/resource-policy=keep`, or
  uninstall with `--keep-resource=nexusiam-server-data`. Export the master key and take a
  database dump before removing a release either way.

## Deviations from deploy/k8s (deliberate)

1. `spec.replicas` is omitted from the server Deployment while autoscaling is enabled.
   `30-server.yaml` keeps `replicas: 2` next to an HPA, so every `kubectl apply` resets
   the fleet to 2 and discards the autoscaler's decisions.
2. Pod selectors and Service selectors also carry `app.kubernetes.io/name` and
   `app.kubernetes.io/instance`, so two releases in one namespace cannot adopt each other's
   pods. NetworkPolicy selectors stay component-only, matching the manifests — keep one
   release per namespace.
3. Services use named target ports (`http`, `mysql`, `redis`) instead of numbers, and
   `type: ClusterIP` is written explicitly. Same behaviour.
4. `FRONTEND_LOGIN_URL`, `FRONTEND_CONSOLE_URL`, `CORS_ALLOWED_ORIGINS` and
   `WEBAUTHN_RP_ID` are derived from `config.baseUrl` unless set, instead of being repeated
   as literals in one file.
5. `app.kubernetes.io/version` is on the console pod template too; `40-console-gateway.yaml`
   labels only the Deployment object with it.

## Inherited issues (not fixed by the chart)

* **Nothing allows the Ingress controller to reach the gateway.** The three policies in
  `00-namespace.yaml` are default-deny, gateway+console → server, server → datastore. On a
  CNI that enforces NetworkPolicy, published traffic is dropped. The chart renders the
  same three policies; set `networkPolicy.allowGatewayIngress` to the controller's peer
  selector to add the missing rule, or set `networkPolicy.denyIngress.enabled=false`.
* **The bundled Redis has no password** while `SPRING_DATA_REDIS_PASSWORD` is empty.
* **`SESSION_COOKIE_DOMAIN` comments in `10-config-secret.yaml` are garbled** mid-sentence
  ("…少一层心智负担essor 会抛出 IllegalArgumentException"), so the file simultaneously claims a
  leading dot is harmless and that it makes every login return 500. This chart's schema
  rejects a leading dot, which is safe under either reading.
* **`NEXUSIAM_ISSUER: ""` plus a hard-coded `iam.example.com` in `10-config-secret.yaml`**:
  editing only `NEXUSIAM_BASE_URL` in the raw manifests leaves the console URLs, CORS and
  WebAuthn pointing at the old host. Derivation in the chart removes the trap; the manifests
  still have it.
