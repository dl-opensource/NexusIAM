# Kubernetes deployment

The repository offers two equivalent paths that render the same set of objects:

- `deploy/k8s/`: raw manifests ordered by number, applied directly with `kubectl apply -f deploy/k8s/`;
- `deploy/helm/nexusiam/`: a Helm chart for the same objects, with the values collected in `values.yaml` for reuse and parameterisation across environments.

The raw manifests remain the behavioural baseline. A change on one side has to be mirrored on the other, and the `manifests` job in `.github/workflows/ci.yml` runs
`helm lint --strict` plus a render for both the bundled and the external database values, so a drift on either side turns the build red.

| File | Contents |
| --- | --- |
| `00-namespace.yaml` | The namespace |
| `10-config-secret.yaml` | The split between ConfigMap and Secret |
| `20-datastore.yaml` | MySQL and Redis |
| `30-server.yaml` | Backend Deployment, Service and PVC |
| `40-console-gateway.yaml` | Front end and gateway |
| `45-gateway-config.yaml` | Gateway configuration |
| `50-ingress.yaml` | Ingress host placeholder |

## The Helm chart

### Installing

```bash
kubectl create namespace nexusiam
kubectl label namespace nexusiam \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/warn=restricted

helm lint deploy/helm/nexusiam
helm template nexusiam deploy/helm/nexusiam -n nexusiam    # see what would be created first

helm upgrade --install nexusiam deploy/helm/nexusiam -n nexusiam \
  --set config.baseUrl=https://iam.example.com \
  --set ingress.host=iam.example.com \
  --set secrets.masterKey="$MASTER_KEY" \
  --set secrets.bootstrapAdminPassword="$ADMIN_PASSWORD" \
  --set secrets.datasourcePassword="$DB_PASSWORD"
```

> [!WARNING]
> The chart does not create the namespace by default (`namespace.create=false`): once the chart owns the creation, `helm uninstall` also deletes other people's objects inside that namespace. The price is that you have to add the `restricted` Pod security labels yourself, otherwise the runAsNonRoot and capability drops in the manifests are decoration.

The NOTES printed at the end of `helm install` list, item by item, the hazards under the current values: an empty master key with more than one replica, a password still set to the value published in the repository, a default StorageClass that must support ReadWriteMany, an external database with no address filled in.

### Value groups

| Value | Effect | Consequence of getting it wrong |
| --- | --- | --- |
| `image.registry` / `image.tag` | Image repository prefix and tag; also drives `app.kubernetes.io/version` | `latest` combined with `IfNotPresent` keeps hitting a node's stale cache for a long time, so an upgrade does not take effect |
| `config.baseUrl` | The OIDC issuer, the SAML EntityID and every callback address; `FRONTEND_*`, CORS and the WebAuthn domain derive from it when unset | When it is not the same origin the browser actually visits, token validation and the callbacks fail together |
| `config.sessionCookieSecure` | The Secure flag of the session cookie | The Ingress terminates TLS yet this is left `false`, which is the same as crossing the public network in cleartext |
| `config.sessionCookieDomain` | The Domain attribute of the session cookie, **a bare hostname with no leading dot** | A leading dot is rejected outright by the chart's `values.schema.json`; left empty, the main domain and each tenant subdomain sign in separately |
| `secrets.masterKey` | The KEK; the chart deliberately neither generates nor defaults it | When empty, every replica invents its own KEK, which shows up as intermittent decryption failures; if it is lost, the data is unrecoverable |
| `secrets.existingSecret` | Supply the secrets from SealedSecret / ExternalSecrets / Vault instead | Giving only `secrets.create=false` without a name makes rendering fail outright |
| `datastore.bundled` | Bundled MySQL/Redis; set to `false` to use `external.*` | Set to `false` with no address filled in and the backend cannot reach the database and CrashLoops |
| `server.persistence.*` | PVC capacity and accessModes; no `storageClassName` by default | When the default StorageClass does not support RWX the Pod stays Pending |
| `ingress.host` / `ingress.wildcard.enabled` / `ingress.tls.*` | The external domain and the certificate | When `host` is not the same origin as `baseUrl`, the discovery check does not pass |
| `networkPolicy.*` | Reproduces the three network policies in the manifests | See "Issues inherited from the manifests" below |
| `docs.enabled` | The documentation site workload | Off by default; when enabled it exposes a ClusterIP only, so the external entry is yours to add |

### Using an external database

The same idea as the compose `--external-db` overlay:

```bash
helm upgrade --install nexusiam deploy/helm/nexusiam -n nexusiam \
  --set datastore.bundled=false \
  --set external.database.host=mysql.internal \
  --set external.redis.host=redis.internal \
  --set secrets.datasourceUsername=nexus \
  --set secrets.datasourcePassword="$DB_PASSWORD"
```

The rendered result drops the bundled MySQL/Redis and the network policy that opens the data layer, and `SPRING_DATASOURCE_URL` with
`SPRING_DATA_REDIS_HOST` are repointed at the external addresses. The whole JDBC URL can also be overridden directly with `external.database.url` or
`config.datasourceUrl`. The connection string carries no `createDatabaseIfNotExist`, so the database and the account must exist beforehand.

### Deliberate differences from the raw manifests

- When autoscaling is enabled, `spec.replicas` is not rendered: `30-server.yaml` carries both `replicas: 2` and an HPA, so every
  `kubectl apply` pushes the replica count back to 2 and erases the scaler's decision.
- Besides `app.kubernetes.io/component`, the selectors also carry `name` and `instance`, so that two releases in the same namespace cannot take each other over.
  The network policy selectors still match on component only, staying consistent with the manifests.
- Services use a named `targetPort` and state `type: ClusterIP` explicitly; behaviour is unchanged.
- `FRONTEND_LOGIN_URL`, `FRONTEND_CONSOLE_URL`, `CORS_ALLOWED_ORIGINS` and `WEBAUTHN_RP_ID` derive from
  `config.baseUrl` when unset, so changing the domain no longer means aligning four places.

### Issues inherited from the manifests

The chart copies the three policies from `00-namespace.yaml` verbatim: default-deny, gateway+console→server, server→datastore.
**Not one of them allows traffic from the Ingress controller to the gateway**, so on a CNI that actually enforces NetworkPolicy, such as
Calico or Cilium, public requests are dropped at this hop. The chart turns the patch for that hop into a switch:

```bash
--set networkPolicy.allowGatewayIngress[0].podSelector.matchLabels."app.kubernetes.io/component"=ingress-controller
```

The raw manifests have no such switch; you either patch it with `kubectl edit` or turn default-deny off. The remaining verbatim items (the bundled Redis has no
password, and the self-contradictory passage in the `SESSION_COOKIE_DOMAIN` comment) are listed under "Inherited issues" in the chart README.

## Splitting principles

| Data | Goes to | Reason |
| --- | --- | --- |
| Non-sensitive runtime parameters | ConfigMap | Readable and diffable |
| Passwords, keys, tokens | Secret | Needs its own RBAC and audit |
| Database and KEK | PVC | Stateful; `emptyDir` is not an option |

## Probes

The backend uses two grouped health endpoints:

```yaml
livenessProbe:   /actuator/health/liveness
readinessProbe:  /actuator/health/readiness
```

The LDAP and mail component probes are deliberately **switched off** inside the health endpoint: both are configured at runtime per identity source and per tenant, there is no global endpoint for them, and a default probe would try to reach `localhost:389` and `:465`, report DOWN permanently, and drag the overall health status down with it, so replicas get restarted over and over.

## Replica count and the master key

> [!CAUTION]
> **More than one replica requires `NEXUSIAM_MASTER_KEY` to be configured explicitly.** Left empty, each Pod generates its own random KEK and writes it to its own volume; the symptom is intermittent decryption failures — the same field is readable sometimes and not others, depending on which replica serves the request. With HPA enabled the problem is even harder to see.
>
> The same holds when you deploy with the chart: `secrets.masterKey` is deliberately left empty and never auto-generated, because generating a random value on the chart side would swap the KEK on every `helm upgrade`, which is more dangerous than the manifests side. Generate `openssl rand -hex 32` first, store it in your secret manager, then run `helm upgrade`.

## Metrics scraping

The `prometheus.io/scrape` annotation in the manifests **stays off**, for these reasons:

- The gateway returns 404 for `/actuator/**` (with an Ingress in front, `$remote_addr` is the gateway Pod's address, and the internal allow list based on source address misjudges it).
- Annotation-based scraping and a self-authored ServiceMonitor collect the same targets twice.

When you do want it wired up, follow the three steps in the manifest comments: create a Secret holding the API key, create a ServiceMonitor that adds the `Authorization` header, and scrape directly against the Pod port. The chart renders the same set of annotations and likewise keeps `prometheus.io/scrape: "false"`.

## Differences from the compose deployment

| Capability | compose | k8s |
| --- | --- | --- |
| Documentation site | Separate service plus a published port | Not in the raw manifests; the chart offers `docs.enabled`, off by default, and when enabled it exposes a ClusterIP only, leaving the external entry to you |
| Resource limits | `mem_limit` | The manifests already give requests/limits, adjustable to node capacity; the chart turns every entry into a configurable value such as `server.resources` |
| TLS | Terminated by the front gateway | Terminated by the Ingress controller |
| Rolling upgrade | `up -d` with a new image | Native rolling update; `nexusiam-server-data` has accessModes ReadWriteMany and no `storageClassName`, so the cluster's default StorageClass is used — when that class does not support RWX the Pod is stuck in Pending, and you need a class that does or S3 object storage |
| Version alignment | Image tags in `.env` | The manifests hand-write the image tag and `app.kubernetes.io/version` in two places; the chart drives both from `image.tag` (falling back to `Chart.appVersion`) |

## Related documents

| Topic | Document |
| --- | --- |
| Building the images | [Building from source and local development](../guide/development.md) |
| What has to be backed up | [Backup, upgrade and rollback](../deploy/backup-upgrade.md) |
| Configuration reference | [Configuration reference](../deploy/configuration.md) |
| Full table of chart values | `deploy/helm/nexusiam/README.md` and the inline comments in `values.yaml` |
