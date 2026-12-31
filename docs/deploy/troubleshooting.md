# 故障排查

按现象定位，每条给出成因、确认方式与处理。第一节的条目**不产生错误**：配置改了、接口通了、页面正常，只是没生效，只能靠比对配置来源与实际行为发现。

## 静默失败（不报错但没生效）

### compose 没有转发的变量

`server/src/main/resources/application.yml` 用 `${VAR:默认值}` 引用了 90 余个环境变量，但 `deploy/docker-compose.yml` 的 `server.environment` 只列出其中一部分。**不在这份清单里的变量，写进 `deploy/.env` 后重启容器，值传不到 JVM，行为与不填完全一致**，日志与界面上都没有任何提示。

确认某个变量是否被转发的唯一可靠方法：

```bash
cd deploy
docker compose config | sed -n '/^  server:/,/^  console:/p'   # 输出的 environment 段就是容器能读到的全集
docker exec nexusiam-server env | grep -i SESSION_TIMEOUT      # 空输出 = 没转发
```

下列变量在 `application.yml` 里被引用，但 compose 未转发：

| 范围 | 未转发的变量 |
| --- | --- |
| 验证码 | `CAPTCHA_ENABLED`、`CAPTCHA_LIMIT_IP`、`CAPTCHA_LIMIT_TENANT` |
| MFA 与登录凭据时效 | `MFA_PENDING_TTL`、`MFA_TRUSTED_DEVICE_BYPASS`、`LOGIN_OTP_TTL`、`REGISTER_CODE_TTL` |
| 会话 | `SESSION_TIMEOUT` |
| LDAP | `LDAP_CONNECT_TIMEOUT_MS`、`LDAP_READ_TIMEOUT_MS`、`LDAP_PAGE_SIZE` |
| 身份源与地理库 | `IDENTITY_SOURCE_ALLOW_PRIVATE_ENDPOINTS`、`IDENTITY_SOURCE_CSV_BASE_DIR`、`GEO_OFFLINE_ENABLED`、`IP2REGION_XDB_PATH` |
| 联邦端点限流 | `FEDERATION_ANONYMOUS_AUTHORIZE_LIMIT`、`FEDERATION_ANONYMOUS_ACS_LIMIT`、`FEDERATION_ANONYMOUS_METADATA_LIMIT` |
| 日志与开发开关 | `LOG_FILE`、`LOG_LEVEL_APP`、`LOG_LEVEL_SECURITY`、`SQL_INIT_MODE`、`THYMELAF_CACHE`、`HOSTNAME` |

| 现象 | 成因 | 如何确认 | 处理 |
| --- | --- | --- | --- |
| 改 `.env` 里的会话超时/MFA/LDAP 参数，重启后没变化 | 变量不在 compose 的 `server.environment` 清单里 | `docker exec nexusiam-server env \| grep 变量名` 为空 | 用 `SPRING_APPLICATION_JSON` 注入标准 Spring 属性名，见下 |
| 改 `MYSQL_HOST`/`MYSQL_USER`/`MYSQL_PASSWORD`/`REDIS_HOST` 指向外部库，容器仍连内置库 | 这些只参与 `application.yml` 的默认值拼接；compose 注入的是 `SPRING_DATASOURCE_URL`、`SPRING_DATA_REDIS_HOST` 等，非空即整条接管 | `docker compose config` 里 `SPRING_DATASOURCE_URL` 有值 | 改 `SPRING_DATASOURCE_*` 与 `SPRING_DATA_REDIS_*`，或叠 `docker-compose-external-db.yml` |
| `SPRING_APPLICATION_JSON` 生效了，单项变量像被吃掉 | 它是 Spring 原生属性源，优先级高于 compose 注入的单项环境变量与 `application.yml`，与运维直觉相反 | 同一属性在两处写不同值，重启后取到 JSON 侧的值 | 一个属性只在一处配；JSON 里只放没有对应单项变量的旋钮 |
| 品牌页填了自定义 JS/HTML，页面毫无反应 | `customJs`、`customHeadHtml`、`customHtmlTop`、`customHtmlBottom` 只保存并随配置下发，前端刻意不注入、不执行（在口令页执行库内脚本等于给 `login-page:write` 权限者开放凭据钓鱼通道） | 查看页面源码找不到对应节点；控制台该字段旁已写明 | 需要注入脚本只能在反向代理层做，平台不支持 |
| 自定义 CSS 在门户生效、在控制台不生效 | `customCss` 只注入登录门户与服务端渲染页（授权错误页、同意页），不注入控制台，这是设计约束 | 门户生效而控制台无效即符合预期 | 控制台外观走主题预设与明暗档，见[品牌配置](../brand/configuration.md) |
| 给租户设了 `plan=ENTERPRISE`，限额没变化 | `plan` 只在实体/DTO/VO 之间流转供界面展示，没有任何判定读它；实际生效的是 `max_users`、`max_apps`、`max_storage_bytes`、`max_api_rpm` 四项（`0` = 不限） | 改 `max_users=1` 后建第二个用户即被 `QUOTA_EXCEEDED` 拒绝，改 `plan` 不会 | 用四项配额表达限额，`plan` 只当标签 |
| `docker compose up -d` 升级镜像像空跑 | 三个业务镜像默认标签是 `latest`，只 `up` 不会重新解析远端 tag | `docker inspect --format '{{.Image}}' nexusiam-server` 与仓库新摘要不符 | `docker compose pull && docker compose up -d` |
| 升级到新版本后报「列不存在」，但服务一直好好在跑 | `SchemaBootstrap` 补列失败只记 ERROR 并打印待手工执行的 `ALTER`，**不阻断启动**；同时它把 `KEY`/`INDEX`/`PRIMARY KEY`/`CONSTRAINT` 行识别为约束而非列，因此只 `ADD COLUMN`，索引只在空库 `CREATE TABLE` 时产生 | 后端日志搜「存量库补列」；比对 `information_schema.COLUMNS` 与 `db/schema/*.sql` | 用有 `ALTER` 权限的账号执行日志里的 SQL；缺失索引手工补建 |

## 登录与协议

### 前置代理与对外地址

| 现象 | 成因 | 如何确认 | 处理 |
| --- | --- | --- | --- |
| 发现文档里的 `issuer` 与浏览器地址栏不是同一个根 | `issuer` 取自配置而非请求：`nexusiam.issuer` 照抄，未配则用去掉尾斜杠的 `nexusiam.base-url`，与 `Host` 头无关 | `curl -s http://127.0.0.1:9080/.well-known/openid-configuration \| grep issuer` 与容器 `NEXUSIAM_BASE_URL` 比对 | 把 `NEXUSIAM_ISSUER` 显式配成对外根地址；应用侧需清发现缓存后重试 |
| 页面能打开，但登录成功后又回到登录页 | 三件事之一：`issuer`/`FRONTEND_LOGIN_URL` 与访问域名不同源；会话 Cookie 因 `Secure` 与 http 冲突被丢弃；前置层没转发 `X-Forwarded-Proto` | 依次核对发现文档、`Set-Cookie`、DevTools 里 Cookie 的 Secure 位 | 见[反向代理与 TLS](reverse-proxy.md)：转发 `Host` 与 `X-Forwarded-Proto`，https 终止时置 `SESSION_COOKIE_SECURE=true` |
| 用租户子域访问却落进默认租户 | 租户按主机名识别（`TenantResolveFilter` 取 `request.getServerName()`），前置层不改写 `Host` 时后端只看到上游主机名 | 容器内看到的 serverName 是否为 `nginx` 之类；接口返回的租户编码是否恒为 `default` | 前置层必须 `proxy_set_header Host $host;`（`deploy/nginx/proxy-common.inc` 已如此），额外后缀配 `NEXUSIAM_TENANT_DOMAIN_SUFFIXES` |
| HTTPS 部署上按请求派生 `Secure` 的短效 Cookie（如链接令牌）被浏览器丢弃 | 内层网关只 listen 80，若用 `$scheme` 覆盖式写 `X-Forwarded-Proto`，外层终结的 https 信息被抹掉，`request.isSecure()` 恒假 | `X-Forwarded-Proto` 到达后端时是否为 `http` | 有则保留、无则回退（`$nexusiam_forwarded_proto` 的写法），不要无条件覆盖 |
| 换域名后所有人 Passkey 失效 | `WEBAUTHN_RP_ID` 必须等于用户实际访问的主机（留空时由 `NEXUSIAM_BASE_URL` 的主机名推导，即父域）；已注册凭据与该值绑定 | 「我的设备」里的凭据仍在但断言被拒 | 上线前定稿该值；不要填成某个租户子域，那会让其余子域全部失联 |
| 未登录时被送到 SPA 首页，回来再跳一次 | `FRONTEND_LOGIN_URL` 的路径不是 `/login`，回跳地址被二次包裹 | 启动日志有 `nexusiam.frontend.login-url=... 的路径不是登录页 /login` 的 WARN | 值以 `/login` 结尾，且不要自带 `tenant` 参数 |

### 登录类

| 现象 | 可能原因 | 核对 |
| --- | --- | --- |
| 登录报「用户名或口令错误」但账号存在 | 账号处于待激活或已停用；登录名识别顺序是用户名→邮箱→手机号 | 用户详情的状态字段；审计日志的登录失败记录 |
| 提示账号已锁定 | 试错达到阈值（默认 5 次锁 30 分钟） | 用户列表的锁定到期时间；口令策略的阈值配置 |
| 登录后立刻被要求改密 | 账号带强制改密标记（播种或管理员重置所致） | 门户提示即为原因，改密后消失 |
| 登录成功又回到登录页 | Cookie 未写入：域不匹配、`Secure` 与 http 冲突、前置层丢了 `X-Forwarded-Proto` | 浏览器应用存储里的会话 Cookie 名应为 `{前缀}_T{租户id}` |
| 设了 `SESSION_COOKIE_DOMAIN` 但每次都要重登 | 该值与实际访问主机不同后缀，浏览器不会回传。前导点写法**已在入口归一化**（`.example.com` → `example.com`），不再是故障源 | DevTools 里该 Cookie 是否存在、`Domain` 列是什么 |
| 多租户之间会话互相顶掉 | 设置了父域 Cookie 域 | 会话 Cookie 应按租户拆分；父域放宽的代价是子域互信，须与 `SESSION_COOKIE_SECURE=true` 同用 |
| 二次验证收不到邮件 | `MAIL_HOST` 留空即关闭邮件 | 发送日志与邮件通道状态 |

### 协议类

| 现象 | 可能原因 | 核对 |
| --- | --- | --- |
| 授权时报 redirect_uri 不匹配 | 回调按**完整字符串精确比对**，带 `*.` 的通配会被剔除 | 应用配置里的回调列表 |
| 令牌无法验签 | 签名密钥被轮换或吊销，或首启未成功播种密钥 | 签名密钥页的状态与激活时间；JWKS 是否含该 `kid` |
| 重启后旧令牌全部失效 | 从未落库过签名密钥，一直在用内存兜底密钥 | 签名密钥表是否有记录 |
| SAML 上游回跳后报 `Invalid audience` | 元数据里的实体标识与实际登录链路使用的不是同一个值 | 用获取元数据的那个 URL 直接比对 issuer |
| SAML 元数据返回 503 | 没有已激活的签名密钥 | 生成并激活一把 RS256 签名用途密钥 |
| CAS 校验拿不到属性 | 用了 2.0 端点（无属性块），或该服务未配置属性释放 | 改用 `/cas/p3/serviceValidate`；检查服务配置 |
| 开放 API 返回一段 HTML | 网关缺少 `/open/` 的显式转发，请求落进了 SPA | 容器网关配置 |

### 从其它 IdP 迁移时的协议假设

这些不是故障，是**平台刻意不提供的能力**，按旧 IdP 的契约配置对接方会在第一次真实调用才暴露。

| 方向 | 不成立的假设 | 实际行为 | 如何确认 |
| --- | --- | --- | --- |
| OIDC | `password` 授权类型 | 不接受：SAS 1.0 起移除了它的 provider，应用侧保存含该值时被明确拒绝 | 应用的授权类型列表里选不到 `password` |
| OIDC | `urn:ietf:params:oauth:grant-type:jwt-bearer`（RFC 7523） | 同上，登记后只会得到 `unsupported_grant_type`；与 NHI 的 `JWT_BEARER` 凭证形态无关 | 保存历史配置时报错并列出可选值 |
| OIDC | RFC 7591 动态客户端注册 | 刻意未启用，发现文档不宣告 `client_registration_endpoint` | `curl -s .../.well-known/openid-configuration \| grep registration` 无输出 |
| OIDC | 刷新令牌重放检测 / 家族吊销 | 刷新是轮换，旧值轮换后立即失效，但**被重放时不会连带撤销整条授权链**（SAS 只回一个笼统错误） | 令牌台账里该行为记为「轮换」而非「吊销」 |
| OIDC | 独立的 `idTokenTimeToLive` 配置 | 没有该项，id_token 跟随 access token 有效期 | `application.yml` 与 `TokenSettings` 构造处都搜不到 |
| SCIM | `POST /Users/.search`、`/Me`、ETag/`If-Match` | 三个都没有：只有 `GET/POST /Users`、`GET/PUT/PATCH/DELETE /Users/{id}` 与 Groups、Bulk、发现文档；`ServiceProviderConfig` 广告 `etag.supported=false` | `curl -s .../scim/v2/ServiceProviderConfig` 看 `etag` |
| CAS | `format=JSON` | 不支持，`/validate` 出纯文本、其余出 XML | `/cas` 下的端点只有 `validate`、`serviceValidate`、`p3/serviceValidate`、`proxyValidate`、`proxy` |
| SAML | `rsa-sha1` 签名算法 | 双向都拒绝：签发不用，验签白名单 `REDIRECT_SIG_ALGS` 不含它 | 带 `SigAlg=...rsa-sha1` 的请求被拒 |
| SAML | HTTP-Artifact 绑定 | 未启用（没有 SOAP 的 `ArtifactResolutionService`），命中时返回明确的错误页 | 元数据解析阶段即拒绝只提供 Artifact 绑定的 IdP |
| SAML | 入站断言加密 | 不解密：上游送来 `EncryptedAssertion` 直接被拒 | 联邦登录失败日志 `rejectEncryptedAssertion` |
| Forward Auth | 判定异常时是否放行 | **fail-closed**：路由表查不到、依赖不可用一律 503，未匹配路径一律 403，绝不回 2xx | 见[Forward Auth 网关接入](../dev/forward-auth.md)：Traefik/nginx 侧表现为 502/500 或整站被拒，而非误放行 |

## 启动与部署

| 现象 | 成因 | 如何确认 | 处理 |
| --- | --- | --- | --- |
| 加密字段偶发解不开，多副本下同样的数据时好时坏 | `NEXUSIAM_MASTER_KEY` 留空 ⇒ 每个副本首启各自生成随机 KEK 写进容器内的 `kek.bin` | 启动日志有 `KEK not configured, generated a random one` 的 WARN | 所有副本配同一个主密钥（按 SHA-256 派生，任何非空串都可以，但**之后不能再改**） |
| 启动即退出，日志 `KEK file ... has invalid length` | `kek.bin` 必须是恰好 32 字节；长度不符时程序**拒绝启动而不是覆盖**，覆盖会让全部密文永久不可解 | 文件字节数；挂载路径是否指向了别的服务数据 | 恢复原文件；确实要重建密钥则按备份与回滚流程重建租户并清空加密列 |
| 换主密钥或重建 `kek.bin` 后，历史密文全部读不出 | KEK 派生值一变，库内所有 `*_cipher` 列的 DEK 就封不动了，没有恢复通道 | 用备份库试解一条可复现 | 唯一处置是重写这些数据；把主密钥纳入备份与变更评审 |
| 执行过 `docker compose down -v` 后既丢配置又丢附件又丢日志 | `nexusiam-data` 卷挂着整个 `/var/lib/nexusiam`，里面同时是 `kek.bin`、`storage/`（本地存储）、`logs/` | `docker volume inspect nexusiam-data` 看挂载点内容 | 不要用 `down -v`；卷的备份与恢复见[备份、升级与回滚](backup-upgrade.md) |
| 后端 `Exited(1)` / k8s `CrashLoopBackOff`，但探针一直是 UP | 播种失败刻意让进程非 0 退出：`/actuator/health` 只探 DB 与 Redis（LDAP、mail 探针为关），编排会把流量导入一个登录不进去的副本 | 日志有 `NexusIAM 初始化失败，拒绝以不完整数据启动` | 修数据库权限或连接串后重启，播种幂等，从失败处继续 |
| 为了「加固」把 `BOOTSTRAP_ENABLED=false`，新库起不来 | 该开关跳过的是整条初始化：权限点目录、内置角色、签名密钥、注册客户端一起不建，控制台登录不进去 | 库内 `nxi_permission` 为空 | 保持 `true`，要改的是 `BOOTSTRAP_ADMIN_PASSWORD` 等出厂凭据值 |
| 外部库首启报建库失败 / 库根本没被建出来 | compose 注入的 `SPRING_DATASOURCE_URL` 是整条 JDBC URL 且**不带** `createDatabaseIfNotExist`（托管库通常不给建库权限） | 比对 `docker compose config` 输出的 URL 与 `application.yml` 的本地默认值 | 先手工建库再启动 |
| 中文写入后变成 `?` | URL 与库表字符集不是 `utf8mb4`；内置 MySQL 已在启动参数里钉死 `utf8mb4`，外部库没人管 | `SELECT @@character_set_database, @@collation_database` | 库与表改 `utf8mb4`，URL 保留 `useUnicode=true&characterEncoding=UTF-8` |
| 首启权限不足 / 升级后缺列 | 首启要建 89 张 `CREATE TABLE IF NOT EXISTS`，存量库升级还要 `ALTER TABLE ... ADD COLUMN` | 应用账号的权限；`SchemaBootstrap` 的失败日志 | 建库期给 DDL 权限，稳定运行期再回收 |
| `docker compose -f docker-compose.yml -f docker-compose-external-db.yml up -d` 报 `unknown tag !<` | 该覆盖文件用 `!reset` 抹掉 `server.depends_on`，需要 Compose v2.24.4+ | `docker compose version` | 升级 Docker Desktop / Compose 插件 |
| 加 `--build` 后构建失败，提示找不到文件 | 构建上下文分别指向 `../server`、`${CONSOLE_CONTEXT:-../console}` 与仓库根，只拷 `deploy/` 目录不够 | `docker compose config` 里的 `build.context` | 在完整源码树根目录执行；文档站的上下文必须是仓库根（构建期以 `?raw` 读入 `docs/`，靠根级 `.dockerignore` 收窄） |
| 所有容器报告 healthy，外部访问却超时 | 网关默认已是 `${HTTP_BIND:-0.0.0.0}:${HTTP_PORT:-9080}`，外部可达，因此超时通常不出在绑定上：一是安装时加了 `--bind-loopback`（或 `.env` 里写了 `HTTP_BIND=127.0.0.1`），把网关收回了回环；二是宿主机防火墙或云安全组没放行 `HTTP_PORT`。后端则恒为 `127.0.0.1:${SERVER_PORT:-8080}`（`.env` 里写 9081）且没有开关，健康检查探的又是容器内部的 `127.0.0.1`，所以编排视角一切正常 | 宿主机 `ss -ltnp \| grep 9080` 看监听地址是 `0.0.0.0` 还是 `127.0.0.1`；`grep HTTP_BIND .env`；从另一台机器 `curl` 是否超时 | 需要对外就撤掉 `--bind-loopback`（把 `HTTP_BIND` 改回 `0.0.0.0`）并放行防火墙，注意放开后这一跳是明文 HTTP，TLS 按[反向代理与 TLS](reverse-proxy.md) 的两条路补齐；监听已是 `0.0.0.0` 仍不通则是防火墙或安全组。文档站相反：`DOCS_BIND` 默认 `0.0.0.0`，只走内网时要显式收窄 |

## 权限与租户

| 现象 | 成因 | 如何确认 | 处理 |
| --- | --- | --- | --- |
| 新增的查询读到了别的租户的数据 | 租户隔离**逐条手写**为 `tenant_id IN (0, :tenantId)`（平台租户 0 与当前租户并列），工程刻意没有启用 MyBatis-Plus 的 `TenantLineInnerInterceptor`，漏写谓词不会有任何报错 | `grep -rn "TenantLineInnerInterceptor" server/src/main/java` 只命中注释；新 Mapper 的 SQL 必须自带条件 | 评审每条手写 SQL；用两个租户的数据交叉验证读与写 |
| 新建的租户谁都登录不进去，而创建接口返回成功 | `TenantService.create` 只写租户行与配额，不建根组织、不建用户、不建角色 | 新租户下用户列表为空 | 调用租户的「引导管理员」（`TenantBootstrapService.bootstrapAdmin`），一个事务内建根组织、管理员并绑内置角色 |
| 审批工单没人处理却自动通过了 | 这是静默的授权绕过：解析不到审批人的节点被自动跳过，**所有节点都解析不到人时整单按「无人可审」直通**，避免工单永久挂死 | 工单轨迹里的自动通过记录；节点 `approverType` 指向的组/角色在本租户是否为空 | 流程末尾补一个必定解析到人的兜底节点，别依赖空组 |
| 新控制台页面谁都看不见 | 导航由路由表推导并按权限码过滤：路由声明了 `permission` 而当前角色没这条码 ⇒ 条目直接不渲染 | 直接敲 URL 能进 = 权限过滤问题；进不去 = 后端权限点缺失 | 权限点由 `DataBootstrap` 每次启动补种，内置角色按目录重新绑定，**自建角色不会自动获得新码**，需在角色里手勾 |
| 担心 `/open/v1/custom/{code}` 被当成任意代码或任意 URL 执行 | 自定义只体现在路径与方法上：`operationCode` 必须指向出厂目录里的操作，参数靠预置值收窄，不接受自由 URL 或脚本 | 保存非目录内编码被拒；调用只落到已登记操作 | 无需额外处理；要扩能力是往出厂目录加工，而不是绕过它 |

## 数据与容量

| 现象 | 成因 | 如何确认 | 处理 |
| --- | --- | --- | --- |
| 库体积持续单调上涨，最终磁盘写满 | 审计表没有保留期与清理任务，**这是设计**：`nxi_audit_log` 是哈希链（`seq_no`/`prev_hash`/`record_hash`），应用自己删行会让 `verifyChain` 从断点起整体校验失败，等于亲手毁掉防篡改能力 | `application.yml` 的 `nexusiam.audit` 段注释已写明不提供 `retention-days` | 留存与归档在 DBA 侧做：按时间分区、导出后 `DROP PARTITION`，不要给应用加删除入口 |
| 后端反复重启，日志有播种失败 | 数据库权限不足、连接串错误、Redis 不可达 | 修正后重启即可从失败处继续，播种逐步幂等 | 见[安装脚本](install-script.md)的等待与重试段 |
| 报 `bad SQL grammar` 且提示列不存在 | 存量库缺列，且 `SchemaBootstrap` 因权限拒绝补加 | 后端日志会打印待手工执行的 DDL | 用有 `ALTER` 权限的账号执行；根因见「静默失败」末行 |

## 界面与品牌类

| 现象 | 可能原因 | 核对 |
| --- | --- | --- |
| 改了品牌没生效 | 只保存了草稿，未发布 | 品牌页的版本状态 |
| 自定义 CSS 无效 | 该字段只注入登录门户与服务端渲染页，**不注入控制台** | 这是设计约束，见[品牌配置](../brand/configuration.md) |
| 自定义 JS 完全不执行 | 平台不注入脚本类字段 | 同上 |
| 切了预设但颜色没变 | 主色/圆角被租户显式改过，覆盖在预设之上 | 预设卡片会标「已改配色」，再点一次整套复位 |
| 暗色切换按钮无效 | 所选预设锁定了明暗档 | 仅「简约黑白」跟随本机档位 |
| 登录页看不到第三方按钮 | 上游未启用、未勾选「在登录页展示」、类型没有适配器，或开关 `enable_social` 关闭 | 可用性接口返回的列表 |

## 集成类

| 现象 | 可能原因 | 核对 |
| --- | --- | --- |
| 保存上游身份源被拒绝，提示 LDAP 不支持 | 有意约束：LDAP 是目录协议，无浏览器授权流程 | 改配身份源做同步 |
| 上游地址无法保存 | SSRF 防护：默认拒绝私网；即使放开，环回与元数据地址仍拒绝 | 使用可公网解析的地址 |
| 同步没拉起任何人 | 匹配键与冲突策略导致全部跳过，或数据范围配置过窄 | 同步明细里的跳过原因与字段差异 |
| 升级后突然开始向应用推账号 | 开通列在旧版本无消费方 | 见[备份、升级与回滚](backup-upgrade.md)的核对项 |
| 审批工单无人处理却自动通过了 | 所有节点都解析不到审批人时按「无人可审」直通 | 工单轨迹里的自动通过记录；补一个必定解析到人的兜底节点 |

## 开发环境

| 现象 | 成因 | 如何确认 | 处理 |
| --- | --- | --- | --- |
| 前端装完依赖起不来，或装出两套 node_modules | 必须用 corepack 激活的 pnpm（`console/package.json` 的 `packageManager` 锁定 `pnpm@10.34.5`）；全局装的 pnpm 8 解析口径不同，可能直接报 `ERR_PNPM_UNSUPPORTED_ENGINE` | `corepack pnpm -v` 是否为锁定版本 | 命令一律写成 `corepack pnpm ...`，不要混用裸 `pnpm` |
| `mvn -Dtest=A+B test` 报没有匹配到测试 | Surefire 的多类选择用逗号分隔，`+` 不是分隔符 | 换成 `mvn -Dtest=A,B test` 即命中 | 用逗号；命令清单见[源码构建与本地开发](../guide/development.md) |

## 日志与诊断入口

| 位置 | 内容 |
| --- | --- |
| 容器日志 | `docker logs nexusiam-server` |
| 文件日志 | `/var/lib/nexusiam/logs/nexusiam.log`，50MB 滚动、保留 14 份、总量 2GB |
| 日志行 | 带 `traceId` 与 `tenant`，可据此把一次请求在审计、日志与决策记录之间串起来 |
| 网关日志 | `nexusiam-gateway-logs` 卷 |
| 健康 | `/actuator/health/liveness`、`/readiness`（内网访问） |

生产 profile 刻意不打 MyBatis 的 SQL 日志：其中会出现口令哈希、密钥密文与用户个人信息。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 架构与链路 | [系统架构](../start/architecture.md) |
| 加固项 | [生产加固清单](../security/hardening.md) |
| 变量与优先级 | [配置项参考](configuration.md) |
| 入口与转发头 | [反向代理与 TLS](reverse-proxy.md) |
| Forward Auth 的失败语义 | [Forward Auth 网关接入](../dev/forward-auth.md) |
| 卷与主密钥的备份 | [备份、升级与回滚](backup-upgrade.md) |
