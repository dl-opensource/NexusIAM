# Kubernetes 部署

仓库提供两条等价路径，渲染出来的对象一致：

- `deploy/k8s/`：按序号编排的原始清单，`kubectl apply -f deploy/k8s/` 直接生效；
- `deploy/helm/nexusiam/`：同一组对象的 Helm 图表，把取值收进 `values.yaml`，便于多环境复用与参数化。

原始清单仍是行为基准。改了一边要同步另一边，`.github/workflows/ci.yml` 的「部署清单」作业会跑
`helm lint --strict` 与内置／外部数据库两种取值的渲染，任一边跑偏都会红。

| 文件 | 内容 |
| --- | --- |
| `00-namespace.yaml` | 命名空间 |
| `10-config-secret.yaml` | ConfigMap 与 Secret 划分 |
| `20-datastore.yaml` | MySQL 与 Redis |
| `30-server.yaml` | 后端 Deployment、Service 与 PVC |
| `40-console-gateway.yaml` | 前端与网关 |
| `45-gateway-config.yaml` | 网关配置 |
| `50-ingress.yaml` | Ingress 域名占位 |

## Helm 图表

### 安装

```bash
kubectl create namespace nexusiam
kubectl label namespace nexusiam \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/warn=restricted

helm lint deploy/helm/nexusiam
helm template nexusiam deploy/helm/nexusiam -n nexusiam    # 先看会创建什么

helm upgrade --install nexusiam deploy/helm/nexusiam -n nexusiam \
  --set config.baseUrl=https://iam.example.com \
  --set ingress.host=iam.example.com \
  --set secrets.masterKey="$MASTER_KEY" \
  --set secrets.bootstrapAdminPassword="$ADMIN_PASSWORD" \
  --set secrets.datasourcePassword="$DB_PASSWORD"
```

> [!WARNING]
> 图表默认不创建命名空间（`namespace.create=false`）：图表一旦负责创建，`helm uninstall` 就会连带删掉该命名空间里别人的对象。代价是 `restricted` 的 Pod 安全标签要自己补上，否则清单里的 runAsNonRoot 与 capability 丢弃只是摆设。

`helm install` 结束时打印的 NOTES 会逐条列出当前取值下的隐患：主密钥为空却多副本、口令仍是仓库里的出厂值、默认存储类必须支持 ReadWriteMany、外部数据库没填地址等。

### 取值分组

| 取值 | 作用 | 取错的后果 |
| --- | --- | --- |
| `image.registry` / `image.tag` | 镜像仓库前缀与标签，同时驱动 `app.kubernetes.io/version` | `latest` 配 `IfNotPresent` 会长期命中节点旧缓存，升级不生效 |
| `config.baseUrl` | OIDC issuer、SAML EntityID 与所有回调地址；`FRONTEND_*`、CORS、WebAuthn 域缺省由它派生 | 与浏览器实际访问的源不同源时，令牌校验与回调一起失败 |
| `config.sessionCookieSecure` | 会话 Cookie 的 Secure 位 | Ingress 终结 TLS 却置 false，等于明文过公网 |
| `config.sessionCookieDomain` | 会话 Cookie 的 Domain，**裸主机名、不带前导点** | 带前导点会被图表的 `values.schema.json` 直接拒绝；留空则主域与租户子域各自重登 |
| `secrets.masterKey` | KEK，图表刻意不生成也不默认 | 留空时每个副本自造 KEK，表现为间歇性解密失败；丢失则数据不可恢复 |
| `secrets.existingSecret` | 改由 SealedSecret / ExternalSecrets / Vault 供给 | 只给 `secrets.create=false` 而不给名字会直接渲染失败 |
| `datastore.bundled` | 内置 MySQL/Redis；置 false 走 `external.*` | 置 false 又没填地址时，后端连不上库并 CrashLoop |
| `server.persistence.*` | PVC 容量与 accessModes，缺省不指定 storageClassName | 默认存储类不支持 RWX 时 Pod 一直 Pending |
| `ingress.host` / `ingress.wildcard.enabled` / `ingress.tls.*` | 对外域名与证书 | host 与 `baseUrl` 不同源时 discovery 校验不通过 |
| `networkPolicy.*` | 复刻清单里的三条网络策略 | 见下方「沿袭清单的问题」 |
| `docs.enabled` | 文档站工作负载 | 默认关闭；开启后只有 ClusterIP，需自行加入口 |

### 使用外部数据库

与 compose 的 `--external-db` 覆盖层同一思路：

```bash
helm upgrade --install nexusiam deploy/helm/nexusiam -n nexusiam \
  --set datastore.bundled=false \
  --set external.database.host=mysql.internal \
  --set external.redis.host=redis.internal \
  --set secrets.datasourceUsername=nexus \
  --set secrets.datasourcePassword="$DB_PASSWORD"
```

渲染结果会去掉内置 MySQL/Redis 与那条放行数据层的网络策略，`SPRING_DATASOURCE_URL` 与
`SPRING_DATA_REDIS_HOST` 改指外部地址。整串 JDBC URL 也可以直接用 `external.database.url` 或
`config.datasourceUrl` 覆盖。连接串不带 `createDatabaseIfNotExist`，库和账号要先建好。

### 与原始清单的刻意差异

- 开启自动伸缩时不渲染 `spec.replicas`：`30-server.yaml` 同时保留 `replicas: 2` 与 HPA，每次
  `kubectl apply` 都会把副本数按回 2，抹掉伸缩器的判断。
- 选择器除 `app.kubernetes.io/component` 外还带 `name` 与 `instance`，避免同一命名空间里两个发布互相接管。
  网络策略的选择器仍只按 component，保持与清单一致。
- Service 使用具名 `targetPort` 并显式写出 `type: ClusterIP`，行为不变。
- `FRONTEND_LOGIN_URL`、`FRONTEND_CONSOLE_URL`、`CORS_ALLOWED_ORIGINS`、`WEBAUTHN_RP_ID` 缺省由
  `config.baseUrl` 派生，改域名不再需要四处对齐。

### 沿袭清单的问题

图表照搬 `00-namespace.yaml` 的三条策略：default-deny、gateway+console→server、server→datastore。
**没有任何一条放行 Ingress 控制器到网关的流量**，在用 Calico/Cilium 这类真正执行 NetworkPolicy 的
CNI 上，公网请求会在这一跳被丢弃。图表把补这一跳的口子做成开关：

```bash
--set networkPolicy.allowGatewayIngress[0].podSelector.matchLabels."app.kubernetes.io/component"=ingress-controller
```

原始清单没有这个开关，只能用 `kubectl edit` 补，或关掉 default-deny。其余照搬项（内置 Redis 无口令、
`SESSION_COOKIE_DOMAIN` 注释里那段自相矛盾的文字）见图表 README 的「Inherited issues」。

## 划分原则

| 数据 | 去处 | 理由 |
| --- | --- | --- |
| 非敏感运行参数 | ConfigMap | 可读、可 diff |
| 口令、密钥、令牌 | Secret | 需要单独的 RBAC 与审计 |
| 数据库与 KEK | PVC | 有状态，不能用 emptyDir |

## 探针

后端使用 liveness 与 readiness 两个分组端点：

```yaml
livenessProbe:   /actuator/health/liveness
readinessProbe:  /actuator/health/readiness
```

健康检查里刻意**关闭** LDAP 与邮件组件探针：这两类是运行期按身份源与租户配置的，不存在全局端点，默认探针会去连 `localhost:389` 与 `:465`，恒为 DOWN 并把整体健康状态一起拖成 DOWN，导致副本被反复重启。

## 副本数与主密钥

> [!CAUTION]
> **多副本必须显式配置 `NEXUSIAM_MASTER_KEY`。** 留空时每个 Pod 各自生成随机 KEK 写入自己的卷，表现是间歇性解密失败——同一个字段有时能读有时不能读，取决于请求落在哪个副本。开启 HPA 时这个问题更隐蔽。
>
> 用图表部署时同理：`secrets.masterKey` 刻意留空且不会自动生成，图表侧生成随机值会让每次 `helm upgrade` 换一把 KEK，比清单侧更危险。取值前先 `openssl rand -hex 32`，存进密钥管理再 `helm upgrade`。

## 指标抓取

清单里的 `prometheus.io/scrape` 注解**保持关闭**，原因：

- 网关对 `/actuator/**` 返回 404（Ingress 前置时 `$remote_addr` 是网关 Pod 的地址，基于源地址的内网白名单会误判）。
- 注解抓取与自建 ServiceMonitor 会重复采集。

需要接入时按清单注释的三步走：建立存放 API 密钥的 Secret、创建带 `Authorization` 头的 ServiceMonitor、抓取源直连 Pod 端口。图表渲染同一组注解，同样保持 `prometheus.io/scrape: "false"`。

## 与 compose 部署的差异

| 能力 | compose | k8s |
| --- | --- | --- |
| 文档站 | 独立服务 + 端口 | 原始清单未包含；图表提供 `docs.enabled`，默认关闭，开启后只有 ClusterIP，对外入口需自行加 |
| 资源限制 | `mem_limit` | 清单已给出 requests/limits，按节点容量调整即可；图表把每一项都做成 `server.resources` 等可配项 |
| TLS | 由前置网关终结 | 由 Ingress 控制器终结 |
| 滚动升级 | `up -d` 换镜像 | 原生滚动；`nexusiam-server-data` 的 accessModes 为 ReadWriteMany，未指定 storageClassName 而取集群默认存储类，默认类不支持 RWX 时 Pod 会卡在 Pending，需换成支持 RWX 的类或改用 S3 存储 |
| 版本对齐 | `.env` 里的镜像标签 | 清单里镜像标签与 `app.kubernetes.io/version` 两处手写；图表由 `image.tag`（缺省取 `Chart.appVersion`）一处驱动 |

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 镜像构建 | [源码构建与本地开发](../guide/development.md) |
| 备份范围 | [备份、升级与回滚](../deploy/backup-upgrade.md) |
| 配置项参考 | [配置项](../deploy/configuration.md) |
| 图表取值全表 | `deploy/helm/nexusiam/README.md` 与 `values.yaml` 的行内注释 |
