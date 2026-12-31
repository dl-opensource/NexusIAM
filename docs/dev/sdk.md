# Java SDK

开放 API 的 Java 客户端，附带 Spring Boot 自动装配。

> [!IMPORTANT]
> SDK 的定位是**调用方客户端**：取令牌、带 Bearer 调 `/open/v1/**`、解统一信封。它**不做** JWT 验签、不做 id_token 校验、不包含服务端过滤器或 Forward Auth 中间件。业务系统若要自行校验令牌，应使用标准库对接 `/oauth2/jwks` 与 issuer。

## 坐标

```xml
<dependency>
  <groupId>cn.devloom</groupId>
  <artifactId>nexusiam-openapi-sdk</artifactId>
  <version>1.0.3</version>
</dependency>
```

Java 21。

## 直接使用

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

实例线程安全，应作为单例复用；`AutoCloseable`，关闭时释放连接资源。

访问器覆盖：`access()`、`users()`、`orgs()`、`groups()`、`roles()`、`permissions()`、`tenants()`、`apps()`、`directory()`。

未封装的操作走逃生口，避免每次平台新增接口都要发版：

```java
client.invoke("POST", "/audit/logs/_search", null, body, SearchResult.class);
```

## Spring Boot 装配

```properties
nexusiam.openapi.base-url=https://iam.example.com
nexusiam.openapi.client-id=svc-reporting
nexusiam.openapi.client-secret=${NXI_SECRET}
nexusiam.openapi.scope=openid
nexusiam.openapi.connect-timeout=5s
nexusiam.openapi.read-timeout=30s
nexusiam.openapi.token-refresh-skew=60s
```

配置了 `base-url` 才装配，容器中提供一个 `NexusIamClient` Bean，且带 `@ConditionalOnMissingBean`，业务侧可覆盖。

## 多租户与热更新

| 组件 | 用途 |
| --- | --- |
| `NexusIamClients` | 按 key 持有多套凭据，提供 `verifyTenantCodes()` 自检 |
| `NexusIamClientRegistry` | 运行期 `refresh` / `remove` / `reloadAll`，凭据轮换后无需重启 |

## 令牌行为

只用 `client_credentials` 取令牌，缓存到期前自动刷新（默认提前 60 秒），收到 401 时使缓存失效并重试一次。

异常分三类：接口错误（带状态码与平台错误码）、认证错误、传输错误。

## 契约保障

SDK 与后端之间有三份防漂移测试：出厂接口清单、字段名、模型结构。后端改了出参字段而 SDK 未同步时，构建阶段就会失败，而不是等到运行期出现空值。

## 尚未发布到 Maven Central

当前需要从源码构建安装到本地仓库：

```bash
cd sdk && mvn -q install
```

发布到中央仓库还需要签名密钥、源码与文档 jar 以及命名空间归属验证。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 接口面与授权 | [开放 API](../dev/open-api.md) |
