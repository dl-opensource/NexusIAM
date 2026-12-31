# 授权与策略

授权与策略分组共六页：角色、权限点、授权策略、应用授权、主体角色、决策日志。三者分工见[核心概念](../start/concepts.md)：权限点回答「能不能调这个接口」，角色是权限点的集合，策略回答「在什么条件下才允许」。

## 角色

`/authz/roles`，权限码 `role:read`。

| 字段 | 说明 |
| --- | --- |
| `type` | `SYSTEM`（内置）/ `CUSTOM` / `APP`（应用级） |
| `scope_type` | `TENANT` / `ORG` / `APP`，界面上表述为「全租户生效 / 限定组织范围 / 限定应用范围」 |
| `code` | 在「租户 × 应用」命名空间内唯一，不是全局唯一 |
| `inherit_role_ids` | 继承的其他角色，展开时做环检测，最大深度 10 |
| `mutually_exclusive` | 互斥角色，用于职责分离 |
| `max_members` | 成员上限，`0` 为不限 |
| `risk_level` | `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`，影响临时权限的风险判定 |

内置角色不可改编码、不可改类型、不可停用、不可删除；租户不能修改平台内置角色，也不能把内置角色授予他人。

### 出厂内置角色

| 编码 | 名称 | 风险级 | 覆盖范围 |
| --- | --- | --- | --- |
| `PLATFORM_ADMIN` | 平台超级管理员 | CRITICAL | 全部权限码 |
| `TENANT_ADMIN` | 租户管理员 | HIGH | 除租户管理、系统配置与对象存储外的全部模块 |
| `USER_ADMIN` | 身份管理员 | MEDIUM | 组织、用户、组、属性、邀请、身份源、同步、上游、联邦 |
| `APP_ADMIN` | 应用管理员 | HIGH | 应用、密钥、单点登录、令牌、策略、授权、角色、权限 |
| `SECURITY_ADMIN` | 安全管理员 | HIGH | 多因素、会话、设备、令牌、风险、告警、行为分析、策略 |
| `AUDITOR` | 审计员 | LOW | 全模块只读 + 审计导出 + 审计验真 |
| `COMPLIANCE_OFFICER` | 合规官 | MEDIUM | 访问审查、审批、审计 |
| `HELPDESK` | 服务台 | MEDIUM | 用户、会话、设备、多因素 |
| `AGENT_OPERATOR` | Agent 运维 | HIGH | 服务账号、API 密钥、Agent、委派 |
| `BRANDING_OPERATOR` | 品牌运营 | MEDIUM | 品牌、登录页、域名、模板、邮件、短信、通知、资产、词条 |

角色没有优先级或权重字段；策略才有 `priority`。

### 职责分离

互斥关系在授予时强制，双向声明取并集，冲突时拒绝并写入审计。出厂矩阵：

- `PLATFORM_ADMIN` / `TENANT_ADMIN` 与 `AUDITOR` / `COMPLIANCE_OFFICER` 互斥
- `USER_ADMIN` 与 `AUDITOR` 互斥

唯一的豁免路径是平台管理员显式携带跳过标记。设计意图很直接：审计员不能同时是管理员，否则「谁改了权限」这件事失去独立见证方。

![角色](../img/console-roles.png)

## 权限点

`/authz/permissions`，权限码 `permission:read`。

编码形如 `资源前缀:动作`。字符集允许字母、数字、冒号、点、下划线、中划线与 `*`，长度不超过 128。

- 45 个模块前缀，动作缺省派生 `read` / `write` / `delete`，另有 24 个模块声明额外动作（共 40 个，如 `key:rotate`、`audit:verify`、`policy:publish`、`user:reset-password`、`agent:invoke`）。
- 出厂共 **158** 个权限点，数量由测试钉死。
- 租户可以自建权限点；内置项不可改不可删，被角色引用时删除请求会被拒绝。
- 权限树按「模块 → 资源类型 → 权限点」三层组织。

### 匹配语义

判定只有三条规则，没有层级递归，也没有分段通配：

1. 精确相等
2. 已授予侧的 `*` 覆盖一切
3. 已授予侧以 `:*` 结尾时按前缀匹配 —— `app:*` 覆盖 `app:read`，但**不**覆盖 `application:read`

通配只允许出现在已授予一侧，请求携带通配一律不通过。会话快照与策略引擎实时查询使用同一个匹配器，避免两条路径口径分叉。

![权限点](../img/console-permissions.png)

## 授权策略

`/authz/policies`，权限码 `policy:read`。

策略正文有两种等价形态：**类 Rego 的 DSL** 与 **结构化 JSON**，可互相转换，可视化编辑器产出 JSON、代码编辑器产出 DSL，同一份语义。

### DSL 形态

```text
policy "生产库只读例外" {
  effect: ALLOW
  priority: 20
  resource: "db:prod:*"
  action: read

  when {
    subject.roles containsAny ["DBA", "ONCALL"]
    environment.country == "CN"
    environment.deviceCompliant == true
    time.hour between 9 and 21
  }
}
```

| 元素 | 取值 |
| --- | --- |
| `effect` | `ALLOW` / `DENY` / `STEP_UP` |
| 比较运算 | `==` `!=` `<>` `>` `>=` `<` `<=` |
| 集合运算 | `contains` / `containsAny` / `containsAll` / `matches` |
| 网段 | `in cidr` |
| 区间 | `between ... and ...` |
| 逻辑 | `and` / `or` / `not`，`when` 块内多条条件隐式 `and` |
| 注释 | `#`、`//` 行注释，`/* */` 块注释 |

变量命名空间：`subject`（角色、组、组织、属性、代申请对象等）、`resource`（标识、类型、属主、标签、敏感级、扩展属性）、`environment`（IP、地理、时段、设备合规、风险分与等级、认证方式、会话时长）、`time`、`request`、`action`。

内置函数：`cidr()`、`count()` / `len()`、`lower()` / `upper()`、`daysBetween()`、`now()`、`inTimeRange()`、`onBehalfOf()`。

### 求值语义要点

| 情形 | 行为 |
| --- | --- |
| 属性缺失 | 返回 null，不抛异常；null 参与比较与集合运算一律为假 |
| 大小写 | `==` / `!=` 敏感；`in`、`contains*`、`matches` 不敏感 |
| `matches` | 通配符而非正则：`*` 任意长度、`?` 单字符；左值为集合时任一元素命中即为真 |
| 求值异常 | `DENY` 与 `STEP_UP` 策略按「条件成立」处理，`ALLOW` 与影子策略可安全跳过 |
| 步数超限 | 判为 `INDETERMINATE`，默认上限 2000 步 |

### 决策顺序

候选按 `priority` 升序（数字越小越优先）加载，先做范围粗筛，再逐条求值：

1. 命中 `DENY` → 立即返回，不再扫描
2. 命中 `ALLOW` → 记录但**继续扫描**，确保低优先级的 `DENY` 仍能生效
3. 命中 `STEP_UP` → 记录首个，最终优先于 `ALLOW`
4. 全部未命中 → 回落默认效果，出厂为 `DENY`

风险兜底独立于策略：风险分达到升级阈值时把 `ALLOW` 改为 `STEP_UP`，达到拒绝阈值时直接拒绝，仅在 `ALLOW` 分支生效。

![授权策略](../img/console-policies.png)

### 版本、影子与试跑

- 每次更新自增版本号并保存正文快照与行级差异；回滚会**产生新版本**，历史不可改写。
- **影子模式**（dry-run）：策略参与求值并记录命中，但不影响最终结论。用于上线前观察一条新策略会拦住谁。
- **试跑**：给定主体、资源、动作与环境，返回结论、命中策略、判定理由与逐步求值轨迹；可携带尚未保存的草稿，不写决策日志。
- **语法校验**：返回带行列号的错误清单，编辑器在保存前调用。
- 支持整包导出与导入，导入可选择按编码覆盖，并给出生成、覆盖、跳过计数。

### 出厂策略

| 编码 | 模型 | 作用 |
| --- | --- | --- |
| `BUILTIN_RBAC_ADMIN_APP_ACCESS` | RBAC | 管理角色可访问应用 |
| `BUILTIN_ABAC_SENSITIVE_EXPORT_GUARD` | ABAC | 高敏数据导出受时段与网段限制 |
| `BUILTIN_STEP_UP_DEVICE_COMPLIANCE` | ABAC | 高敏资源要求设备合规，否则升级认证 |
| `BUILTIN_AGENT_DELEGATION_SCOPE` | PBAC | Agent 越出委派范围直接拒绝 |
| `BUILTIN_SOD_SELF_APPROVAL_DENY` | PBAC | 申请人不得审批自己的申请 |
| `BUILTIN_RISK_ADAPTIVE_STEP_UP` | ABAC | 高风险会话要求升级认证 |

## 应用授权

`/authz/app-grants`，权限码 `app:read`。

`authorization_mode = EXPLICIT` 的应用按此表决定谁能单点登录。授权主体可以是用户、用户组、角色或组织，并可携带应用内角色名（用于断言里的角色属性）与到期时间。

撤销是物理删除，不保留墓碑；查询支持「按主体看可见应用」与「按应用看可访问主体」两个方向，后者会展开组与组织的继承关系。

![应用授权](../img/console-app-grants.png)

## 主体角色

`/authz/subject-roles`，权限码 `role:read`。

角色与主体的绑定台账，四类主体（用户、组、服务账号、Agent）在此统一维护，记录来源（人工 / 规则 / 审批 / 同步）、生效与到期时间、关联工单与回收信息。

绑定组织等价于绑定该组织及其祖先链上的成员。注意：绑定行上的组织范围列只用于唯一键与定向回收，不参与生效判定。

![主体角色](../img/console-subject-roles.png)

## 决策日志

`/authz/decisions`，权限码 `authz:read`。

每次策略求值的落库记录：结论、义务、命中的策略与版本、完整求值轨迹、发起判定的 PEP 来源（网关 / SDK / API）。与审计日志的分工是：审计记录「发生了什么」，决策日志记录「为什么允许或拒绝」。

![决策日志](../img/console-decisions.png)

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 临时权限与审批 | [治理与合规](../console/governance.md) |
| 策略在登录链上的作用点 | [认证安全](../console/security.md) |
