# Java SDK

The Java client for the Open API, with Spring Boot auto-configuration.

> [!IMPORTANT]
> The SDK is positioned as a **caller-side client**: it obtains tokens, calls `/open/v1/**` with a Bearer token, and unwraps the uniform response envelope. It does **not** verify JWT signatures, does not validate `id_token`, and contains no server-side filter or Forward Auth middleware. A business system that needs to validate tokens itself should use a standard library against `/oauth2/jwks` and the issuer.

## Coordinates

```xml
<dependency>
  <groupId>cn.devloom</groupId>
  <artifactId>nexusiam-openapi-sdk</artifactId>
  <version>1.0.4</version>
</dependency>
```

Java 21.

## Direct use

```java
try (NexusIamClient client = NexusIamClient.of(
        "https://iam.example.com", "client_id", "client_secret")) {

    client.users().list(Map.of("pageNum", 1, "pageSize", 50));
    client.orgs().tree();
    client.groups().members(groupId);
    client.roles().permissions(roleId);
    client.directory().exportUsers();
}
```

An instance is thread-safe and should be reused as a singleton; it is `AutoCloseable`, and closing it releases connection resources.

The accessors cover: `access()`, `users()`, `orgs()`, `groups()`, `roles()`, `permissions()`, `tenants()`, `apps()`, `directory()`.

Operations that are not wrapped go through the escape hatch, so that every new platform endpoint does not require a release:

```java
client.invoke("POST", "/audit/logs/_search", null, body, SearchResult.class);
```

## Spring Boot wiring

```properties
nexusiam.openapi.base-url=https://iam.example.com
nexusiam.openapi.client-id=svc-reporting
nexusiam.openapi.client-secret=${NXI_SECRET}
nexusiam.openapi.scope=openid
nexusiam.openapi.connect-timeout=5s
nexusiam.openapi.read-timeout=30s
nexusiam.openapi.token-refresh-skew=60s
```

Auto-configuration applies only when `base-url` is set. It contributes a single `NexusIamClient` bean, annotated with `@ConditionalOnMissingBean`, so the business side can override it.

## Multi-tenancy and hot reload

| Component | Purpose |
| --- | --- |
| `NexusIamClients` | Holds several credential sets by key, with a `verifyTenantCodes()` self-check |
| `NexusIamClientRegistry` | Runtime `refresh` / `remove` / `reloadAll`, so rotating a credential needs no restart |

## Token behaviour

Tokens are obtained with `client_credentials` only, refreshed automatically before the cached token expires (60 seconds ahead by default), and on a 401 the cache is invalidated and the call retried once.

Exceptions fall into three classes: API errors (carrying the status code and the platform error code), authentication errors, and transport errors.

## Contract protection

Three anti-drift tests sit between the SDK and the backend: the built-in operation list, field names, and model structure. If the backend changes a response field and the SDK has not been updated, the build fails at that point rather than surfacing a null value at runtime.

## Not yet published to Maven Central

For now, build from source and install into the local repository:

```bash
cd sdk && mvn -q install
```

Publishing to the central repository still requires a signing key, the sources and documentation jars, and namespace ownership verification.

## Related documents

| Topic | Document |
| --- | --- |
| Interface surface and authorisation | [Open API](../dev/open-api.md) |
