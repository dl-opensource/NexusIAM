# 非人类身份

非人类身份（NHI）管理机器与智能体主体：服务账号、API 密钥、Agent 身份、权限委派、调用日志。它们与人类用户共用同一套角色、权限点与策略引擎，但凭据形态、生命周期与治理约束不同。

## 服务账号

`/nhi/service-accounts`，权限码 `service-account:read`。

面向「一个系统调用另一个系统」的主体。凭据为密钥对，明文只在创建与轮换成功的响应中出现一次，库内保存密文。

| 配置 | 说明 |
| --- | --- |
| `scopes` | 允许的权限码集合，支持 `*` |
| `ip_allow_list` | 来源 IP 白名单 |
| `expires_at` | 到期时间，到期后凭据立即失效 |
| 状态 | 启用 / 停用 / 退休 |

轮换提供新旧凭据并存的宽限窗口，调用方可以在不停机的前提下切换。

![服务账号](../img/console-service-accounts.png)

## API 密钥

`/nhi/api-keys`，权限码 `api-key:read`。

用于开放 API 与 SCIM 的静态凭据，通过 `X-Api-Key` 头或 Bearer 携带。

| 配置 | 说明 |
| --- | --- |
| `owner_type` | `USER` / `SERVICE_ACCOUNT` / `AGENT`，密钥可以归属于人 |
| `secret_prefix` | 形如 `nxi_ak_9f3c` 的可识别前缀，用于在日志与列表中定位是哪把钥匙 |
| `scopes` | 权限范围 |
| `ip_allow_list` | 来源限制 |
| `rate_limit_per_minute` | 单钥匙速率，`0` 为不限 |
| `expires_at` | 到期时间 |

用量按密钥维度统计并保留历史，页面提供用量报表与 Top 消耗排行，支持轮换与吊销。到期与低活跃密钥会被列入访问审查范围。

![API 密钥](../img/console-api-keys.png)

## Agent 身份

`/nhi/agents`，权限码 `agent:read`。

智能体是带额外行为约束的主体：它可能代表某个用户行动，也可能自主调用工具，因此除了「能调什么接口」，还需要回答「能替谁做、能做多快、能碰哪些工具」。

| 配置 | 默认 | 说明 |
| --- | --- | --- |
| `credential_type` | — | `CLIENT_SECRET` / `JWT_BEARER` / `MTLS` / `API_KEY` |
| `trust_level` | `STANDARD` | `SANDBOX` / `STANDARD` / `TRUSTED` |
| `sandbox_mode` | 开 | 沙箱态下限制可访问范围 |
| `max_concurrency` | 10 | 并发调用上限 |
| `rate_limit_per_minute` | 120 | 速率上限 |
| `daily_token_budget` | 0（不限） | 日预算 |
| `data_scope` | — | 数据范围声明 |
| `allowed_tool_patterns` / `denied_tool_patterns` | — | 工具级准入，逗号分隔，支持通配 |
| `delegation_enabled` | 关 | 是否允许接受用户委派 |
| `delegation_max_level` | 1 | 委派链最大深度 |
| `require_human_approval_for` | — | 命中即需人工批准的操作模式 |
| `review_interval_days` | 90 | 复核周期，驱动访问审查 |

Agent 有独立的生命周期事件记录（创建、启用、暂停、恢复、凭据轮换、吊销），状态迁移在页面上显式操作，不允许跨状态跳跃。

![Agent 身份](../img/console-agents.png)

## 权限委派

`/nhi/delegations`，权限码：无（页面按「我授予的 / 我收到的」双视角组织，任何登录用户都能查看自己的部分）。

委派解决「用户把自己的一部分权限临时交给 Agent 代持」的问题，核心是**范围收敛**：

1. 授权方的可委派全集按其自身策略解析：Agent 取工具白名单，服务账号取 scopes，其余回落权限点。取不到白名单时按空集处理，即**拒绝而非放行**。
2. 申请范围超出全集时整条拒绝，不做静默收窄——被委派方需要知道自己实际拿到什么，申请方需要知道自己被拒了什么。
3. 生效范围取交集写回，并记录委派链深度与父委派，深度受 `delegation_max_level` 与平台上限共同约束。
4. 还会校验受托方自身策略是否是所授范围的子集，防止「把 `*` 委派给一个只允许 `crm:*` 的沙箱 Agent」这类名义提权。

委派带到期时间（必填）、最大使用次数与是否需要确认。支持按单条撤回与一键撤回全部。

![权限委派](../img/console-delegations.png)

## 调用日志

`/nhi/call-logs`，权限码 `agent:read`。

每次 Agent 调用的落库记录：主体、被代持的用户、目标工具或接口、结果、耗时、消耗与拒绝原因。列表提供 Top Agent 排行与按主体聚合。日志写入默认异步，避免调用链路被审计拖慢。

用量与调用日志有独立保留期（默认 90 天）并由清理任务按批删除——这两类数据是运营指标，不参与审计链，因此可以安全清理。

![调用日志](../img/console-call-logs.png)

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 机器凭据如何调用开放 API | [开放 API](../dev/open-api.md) |
| 委派范围由策略判定 | [授权与策略](../console/authz.md) |
