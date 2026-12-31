# Kubernetes 部署

`deploy/k8s/` 提供按序号编排的清单，可直接 `kubectl apply -f deploy/k8s/`。

| 文件 | 内容 |
| --- | --- |
| `00-namespace.yaml` | 命名空间 |
| `10-config-secret.yaml` | ConfigMap 与 Secret 划分 |
| `20-datastore.yaml` | MySQL 与 Redis |
| `30-server.yaml` | 后端 Deployment、Service 与 PVC |
| `40-console-gateway.yaml` | 前端与网关 |
| `45-gateway-config.yaml` | 网关配置 |
| `50-ingress.yaml` | Ingress 域名占位 |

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

## 指标抓取

清单里的 `prometheus.io/scrape` 注解**保持关闭**，原因：

- 网关对 `/actuator/**` 返回 404（Ingress 前置时 `$remote_addr` 是网关 Pod 的地址，基于源地址的内网白名单会误判）。
- 注解抓取与自建 ServiceMonitor 会重复采集。

需要接入时按清单注释的三步走：建立存放 API 密钥的 Secret、创建带 `Authorization` 头的 ServiceMonitor、抓取源直连 Pod 端口。

## 与 compose 部署的差异

| 能力 | compose | k8s |
| --- | --- | --- |
| 文档站 | 独立服务 + 端口 | 清单中未包含，需另行部署 |
| 资源限制 | `mem_limit` | 清单已给出 requests/limits，按节点容量调整即可 |
| TLS | 由前置网关终结 | 由 Ingress 控制器终结 |
| 滚动升级 | `up -d` 换镜像 | 原生滚动；`nexusiam-server-data` 的 accessModes 为 ReadWriteMany，未指定 storageClassName 而取集群默认存储类，默认类不支持 RWX 时 Pod 会卡在 Pending，需换成支持 RWX 的类或改用 S3 存储 |

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 镜像构建 | [源码构建与本地开发](../guide/development.md) |
| 备份范围 | [备份、升级与回滚](../deploy/backup-upgrade.md) |
