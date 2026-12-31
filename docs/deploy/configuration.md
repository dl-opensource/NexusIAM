# 配置项参考

配置来源有三层，优先级从高到低：`SPRING_APPLICATION_JSON`、环境变量、`application.yml` 内的默认值。生产 profile 只覆盖少数几项。

`SPRING_APPLICATION_JSON` 排在环境变量之上，会覆盖 compose 注入的单项环境变量（见 `deploy/.env.example` 末节）。因此同一属性在两处都填时以 JSON 侧生效，只对照 `.env` 排查取值会得出相反结论；一个属性不应同时在两处配置。

## 环境变量文件

`.env` 与 `docker-compose.yml` 同目录，由 compose 在启动时读取做变量插值。三种获取方式：

| 方式 | 做法 |
| --- | --- |
| 安装脚本生成 | `bash install.sh --base-url ...`，随机主密钥与口令，文件权限 600 |
| 下载模板手工编辑 | `curl -fsSL -o .env https://raw.githubusercontent.com/dl-opensource/NexusIAM/main/deploy/.env.example` |
| 源码复制 | `cp deploy/.env.example deploy/.env` |

改动后需要重启容器才生效：

```bash
docker compose up -d --force-recreate server
```

`.env` 含真实凭据，仓库的 `.gitignore` 已排除 `deploy/.env`：不要提交，也不要放进构建上下文。

## 最小配置集

只把服务跑起来需要确定四项，其余保持默认即可：

| 项 | 取值 |
| --- | --- |
| `NEXUSIAM_BASE_URL` | 用户浏览器里实际看到的地址 |
| `NEXUSIAM_MASTER_KEY` | 随机 32 字节十六进制串，必须异地备份 |
| `MYSQL_ROOT_PASSWORD` 或 `SPRING_DATASOURCE_PASSWORD` | 随机口令 |
| `HTTP_BIND` | 默认 `0.0.0.0`，装完即对外，但只是明文 HTTP，必须补 TLS；宿主机有前置反代时改回 `127.0.0.1` |

## 分组速览

`deploy/.env.example` 按十二节组织（`# ====` 分节标题共 12 个）：

| 分组 | 关键项 | 说明 |
| --- | --- | --- |
| 镜像与端口 | `HTTP_PORT`、`SERVER_PORT`、`DOCS_PORT`、各 `*_IMAGE` | 端口与镜像标签 |
| 数据存储 | `MYSQL_*`、`SPRING_DATASOURCE_*`、`SPRING_DATA_REDIS_*` | 内置库参数或外部库连接 |
| 密码学与审计 | `NEXUSIAM_MASTER_KEY`、`NEXUSIAM_CRYPTO_ALG`、`AUDIT_HASH_ALG`、`PASSWORD_ALGORITHM` | 主密钥与算法选型 |
| 对外地址 | `NEXUSIAM_BASE_URL`、`NEXUSIAM_ISSUER`、`FRONTEND_LOGIN_URL`、`FRONTEND_CONSOLE_URL`、`CORS_ALLOWED_ORIGINS`、`WEBAUTHN_RP_ID`、`NEXUSIAM_TENANT_DOMAIN_SUFFIXES` | issuer、回调与跨域 |
| 会话与接口文档 | `SPRING_PROFILES_ACTIVE`、`SESSION_COOKIE_*`、`OPENAPI_ENABLED`、`SERVER_JAVA_OPTS`、`PROD_MEM_LIMIT` | 会话与运行参数 |
| 初始化管理员 | `BOOTSTRAP_*` | 首启播种 |
| 邮件（SMTP） | `MAIL_*` | 全局 SMTP |
| 对象存储 | `STORAGE_TYPE`、`S3_*` | 控制台内配置优先 |
| 上游身份联邦 | `FEDERATION_*` | 出站边界、超时与 SSRF 防护 |
| SCIM 供给端点 | `SCIM_*` | 入站接口的权限与分页上限 |
| SCIM 下游开通（出站） | `PROVISIONING_*`、`SYNC_PUSH_RETRY_*` | 出站同步的重试与租约 |
| 其他参数 | `SPRING_APPLICATION_JSON`（注释示例） | 未单列为环境变量的属性注入位 |

## 必须修改的项

| 项 | 不改的后果 |
| --- | --- |
| `NEXUSIAM_MASTER_KEY` | 留空时首启自动生成随机密钥写入数据卷；卷丢失或副本间取值不一致，已入库密文永久无法解密 |
| `MYSQL_ROOT_PASSWORD` | 默认值是公开信息 |
| `NEXUSIAM_BASE_URL` | issuer、SAML 实体标识与所有回调地址的根 |
| `FRONTEND_LOGIN_URL` | 路径必须以 `/login` 结尾；填站点根会产生双层 redirect 包装，启动时输出告警 |
| `FRONTEND_CONSOLE_URL` | 邮件与站内信里的控制台链接 |
| `CORS_ALLOWED_ORIGINS` | 不可填 `*`；**首项**会被写入控制台 OIDC 客户端的回调地址 |
| `WEBAUTHN_RP_ID` | 必须等于用户实际访问的域名；改动使已注册通行密钥全部失效 |
| `BOOTSTRAP_ADMIN_PASSWORD` | 默认口令是公开值 |

## 数据源

```properties
SPRING_DATASOURCE_URL=jdbc:mysql://host:3306/nexusiam?useUnicode=true&characterEncoding=utf8&serverTimezone=Asia/Shanghai
SPRING_DATASOURCE_USERNAME=nexusiam
SPRING_DATASOURCE_PASSWORD=...
SPRING_DATA_REDIS_HOST=...
SPRING_DATA_REDIS_PORT=6379
SPRING_DATA_REDIS_PASSWORD=...
SPRING_DATA_REDIS_DATABASE=0
```

`SPRING_DATASOURCE_URL` 填写后完全接管，不自动建库。连接远端 Redis 必须显式给口令。

## 密码学选型

| 键 | 取值 | 默认 | 说明 |
| --- | --- | --- | --- |
| `NEXUSIAM_CRYPTO_ALG` | `SM4` / `AES` | SM4 | 数据密钥算法，默认国密 SM4；KEK 侧恒为 AES，不随本项改变 |
| `AUDIT_HASH_ALG` | `SM3` / `SHA-256` | SM3 | 审计链摘要 |
| `PASSWORD_ALGORITHM` | `bcrypt` / `argon2` / `sm3-pbkdf2` | bcrypt | 口令签发算法；存量哈希仍可校验 |

**这三项一旦有数据入库就不应再改**：已有密文按写入时记录的算法与密钥标识解密，改配置只影响新写入的行，但混用会让「哪条数据用哪套参数」变成运维负担。

## 会话

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `SESSION_COOKIE_SECURE` | false | 有 TLS 落点时必须 true：前置层终结 HTTPS 回源到网关，或本容器启用了 443。仍是 http 源（网关默认形态即明文 HTTP）时保持 false，否则 `Secure` 位与 http 冲突，浏览器丢弃会话 Cookie |
| `SESSION_COOKIE_NAME` | 前缀 | 实际写出为 `{前缀}_T{租户id}` |
| `SESSION_COOKIE_DOMAIN` | 空 | 空为 host-only；填父域需与 secure 同用。**前导点会在入口被归一化掉**（Spring Session 的校验不允许前导点，平台在 `TenantScopedSessionIdResolver` 先行剥除），因此写与不写等价，但建议按裸主机名书写（容器会抛异常导致所有登录 500） |
| `SESSION_TIMEOUT` | 30m | 见下方「未透传变量」 |

## 首启播种

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `BOOTSTRAP_ENABLED` | true | **不要为了加固关掉它**：关掉后权限目录与角色不会建立，系统表面正常但无人可管理 |
| `BOOTSTRAP_TENANT_CODE` | `default` | 引导租户编码，契约 `^[a-z][a-z0-9-]{1,63}$`，须小写 |
| `BOOTSTRAP_TENANT_NAME` | `NexusIAM 默认租户` | 引导租户显示名，可在控制台改名 |
| `BOOTSTRAP_ADMIN_USERNAME` | `admin` | 改名等于**新建**一个超管，原账号仍在；要改登录名请在控制台操作 |
| `BOOTSTRAP_ADMIN_PASSWORD` | 公开默认值 | 用它建号时会附带强制改密标记；配置为强口令则不附带 |
| `BOOTSTRAP_CONSOLE_CLIENT_ID` | `nexusiam-console` | 控制台是公共客户端，强制 PKCE，**没有密钥** |

播种是 insert-only：改 `CORS_ALLOWED_ORIGINS` 不会修正库里已写入的回调地址。

## 未透传的变量

`application.yml` 支持的一批环境变量**没有出现在 compose 的 environment 列表里**，容器部署下只能通过 `SPRING_APPLICATION_JSON` 注入：

```
LOG_FILE、LOG_LEVEL_APP、LOG_LEVEL_SECURITY、SESSION_TIMEOUT、SQL_INIT_MODE、
CAPTCHA_ENABLED、CAPTCHA_LIMIT_IP、CAPTCHA_LIMIT_TENANT、MFA_PENDING_TTL、
MFA_TRUSTED_DEVICE_BYPASS、LOGIN_OTP_TTL、REGISTER_CODE_TTL、
GEO_OFFLINE_ENABLED、IP2REGION_XDB_PATH、LDAP_*、IDENTITY_SOURCE_*、
MYSQL_USER、MYSQL_PASSWORD、REDIS_HOST/PORT/PASSWORD/DATABASE
```

```properties
SPRING_APPLICATION_JSON={"server":{"servlet":{"session":{"timeout":"1h"}}},"nexusiam":{"captcha":{"enabled":false}}}
```

## 需要重启的改动

除对象存储（控制台内保存即生效）与逐应用同步开关外，所有配置项改动都需要重启进程。平台没有通用热刷新机制——运行期两套取值并存是更难排查的问题。

`SERVER_JAVA_OPTS` 与 `PROD_MEM_LIMIT` 需要**重建**容器而不只是重启。

未被 `docker-compose.yml` 转发的变量清单与逐项核对方法，见[故障排查](troubleshooting.md)的「静默失败」一节。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 生产加固清单 | [生产加固清单](../security/hardening.md) |
| 密钥层次 | [安全模型](../security/model.md) |
