# 身份管理

身份管理分组承载人员的组织结构、账号、分组、扩展属性、注册入口与口令规则，共六个功能页。本页逐项说明字段语义与生效规则。

## 组织架构

`/identity/orgs`，权限码 `org:read`。

组织是一棵树，同一张表内以 `parent_id` 关联，并额外维护物化路径 `path` 与层级 `level`，用于祖先链查询与范围授权展开。

| 字段 | 说明 |
| --- | --- |
| `type` | `COMPANY` / `DIVISION` / `DEPARTMENT` / `TEAM` |
| `leader_user_id` | 组织负责人，用于审批的 `ORG_LEADER` 节点解析 |
| `external_id` + `id_source_id` | 与外部目录部门的对应关系，同步时按此匹配 |
| `sort_no` | 同级排序 |

根组织的 `parent_id` 落库为 `0` 而非 `NULL`，探测逻辑同时接受两种写法，避免第二次启动误判为「组织编码已存在」。

![组织架构](../img/console-orgs.png)

## 用户

`/identity/users`，权限码 `user:read`。

### 标识与唯一性

| 字段 | 唯一范围 | 说明 |
| --- | --- | --- |
| `uuid` | 全局 | 对外主体标识，出现在令牌的 `sub` 与断言属性中；不复用、不回收 |
| `username` | 租户内 | 登录名，软删除行保留墓碑，因此同一用户名在删除后可重新使用 |
| `email` / `mobile` | 应用层判定 | 数据库侧为普通索引，重复时在创建与更新环节拒绝 |
| `employee_no` | 可配置 | 需要唯一时通过自定义属性的 `unique_field` 表达 |

登录时按 `username → email → mobile` 顺序识别账号，三者共用同一个输入框，无额外开关。

### 状态

| 状态 | 含义 | 允许的下一状态 |
| --- | --- | --- |
| `PENDING_ACTIVATION` | 已建号但未激活（自注册未核验、邀请未接受） | `ACTIVE` / `SUSPENDED` / `OFFBOARDED` |
| `ACTIVE` | 正常 | `SUSPENDED` / `OFFBOARDED` / `LOCKED` |
| `SUSPENDED` | 停用，登录被拒 | `ACTIVE` / `OFFBOARDED` |
| `LOCKED` | 口令试错次数达到阈值后的自动锁定 | `ACTIVE` / `SUSPENDED` |
| `OFFBOARDED` | 离职，终态 | 无 |

`LOCKED` 与 `SUSPENDED` 是不同语义：前者由试错计数触发并带 `locked_until`，达到时长后自动恢复；后者是管理动作，不会自行解除。通过「忘记密码」完成重置时只解除自动锁定，不解除管理员手工停用。

### 人员属性

`user_type` 取 `EMPLOYEE` / `CONTRACTOR` / `SERVICE` / `GUEST`；另有昵称、显示名、实名、头像、性别、出生日期、时区、入职与离职日期。显示名与实名分开维护：控制台列表取显示名，断言与邮件模板取实名。

![用户目录](../img/console-users.png)

## 用户组

`/identity/groups`，权限码 `group:read`。

| 类型 | 成员来源 | 说明 |
| --- | --- | --- |
| `STATIC` | 人工维护 | 成员逐条增删 |
| `DYNAMIC` | `rule_expression` | 按 PBAC 规则求值，`refresh_interval_minutes`（默认 60）周期重算 |

成员行记录来源 `MANUAL` / `RULE` / `SYNC` 与可选的 `expire_at`。动态组重算时**只替换 `RULE` 来源的成员**，人工添加与同步写入的成员保留，这是两类成员能共存的前提。

组可以直接作为授权主体，因此「按组授权」不需要中间角色。

![用户组](../img/console-groups.png)

## 自定义属性

`/identity/attr-schemas`，权限码 `attr:read`。

属性定义写入 `nxi_user_attr_schema`，值以 JSON 存放在用户行的 `attributes` 列。

| 配置 | 作用 |
| --- | --- |
| `field_type` | `STRING` / `NUMBER` / `BOOLEAN` / `DATE` / `ENUM` / `JSON` |
| `enum_options` | 枚举候选值 |
| `required` | 创建与更新时校验 |
| `unique_field` | 租户内唯一，冲突时拒绝写入 |
| `masked` | 列表与详情脱敏显示；脱敏字段不会进入令牌的自定义声明 |
| `editable_by_user` | 是否允许在个人门户修改 |
| `show_in_profile` / `show_on_register` | 门户与注册页可见性 |
| `validation_regex` | 格式校验 |

字段停用后历史值保留，不会被清理；字段删除后其键名可被回收复用。自定义属性可以进一步映射为 OIDC 声明与 SAML 属性，见[OIDC 与 OAuth 2.0](../protocols/oidc.md)。

![自定义属性](../img/console-attr-schemas.png)

## 注册邀请码

`/identity/invitations`，权限码 `invitation:read`。

用于在不开放自助注册的情况下定向邀请人员。邀请码携带归属组织、默认角色与有效期，接受后账号进入 `PENDING_ACTIVATION` 或直接 `ACTIVE`，取决于注册配置中的「核验通过后自动激活」。

![注册邀请码](../img/console-invitations.png)

## 口令策略

`/identity/password-policies`，权限码 `user:read`。

### 校验维度

| 维度 | 说明 |
| --- | --- |
| 长度上下限 | 默认 8 / 64 |
| 四类字符 | 大写、小写、数字、特殊字符（定义为非字母数字），默认全部要求 |
| 不含用户名 | 同时检查用户名本体与 `@` 前缀（长度 ≥ 3） |
| 自定义正则 | 追加一条正则约束 |
| 弱口令字典 | 内置 26 条常见口令，仅在 `breach_check_enabled = 1` 时启用 |
| 历史复用 | 与最近 N 条历史口令比对，默认 5，上限 50 |
| 有效期 | `expire_days = 0` 表示永不过期；`warn_before_days` 控制到期前提醒 |
| 试错锁定 | 默认 5 次失败锁定 30 分钟 |

策略生效顺序：租户默认策略 → 租户任一启用策略 → 平台默认策略 → 代码内置兜底。平台级策略对租户只读，不可修改也不可删除。

出厂播种三条平台策略：默认、强安全（12 位起、90 天有效、3 次锁定）、等保三级（8 位起、90 天有效、5 次锁定 15 分钟）。

![口令策略](../img/console-password-policies.png)

### 哈希算法

签发侧只允许三种：`bcrypt`（默认，cost 10）、`argon2`、`sm3-pbkdf2`（20000 轮 / 16 字节盐 / 32 字节，PRF 为 HmacSM3）。

另有六种算法**只能校验、不能签发**，用于承接从其他系统迁入的口令：`md5-user-salt`、`sha256-salt`、`sha512-salt`、`pbkdf2-salt`、`pbkdf2-django`、`plain`。用户以存量哈希登录成功后，平台在同一个会话内透明重算为当前首选算法，重算失败只记录告警、不影响本次登录。

### 批量导入

CSV 导入的表头清单是封闭的：未登记的表头会被当作自定义属性键，若该属性未定义则整个文件每行失败。口令相关的三列必须显式提供：

| 列 | 说明 |
| --- | --- |
| `initial_password` | 明文初始口令，会经过策略校验并置「首次登录必须修改」 |
| `password_hash` | 已有哈希值 |
| `password_algorithm` | 上述八种算法之一 |
| `password_salt` | 外部盐，`pbkdf2-salt` 必填 |

`initial_password` 与 `password_hash` 互斥，同时给值该行失败。哈希导入路径刻意**跳过**策略校验、有效期刷新与历史记录，并置 `must_change_password = 0`——迁移的目的是让用户带着原口令继续登录。`plain` 被明确拒绝，明文口令应走 `initial_password`。

算法与哈希形态不匹配时（例如声明 `bcrypt` 却给了裸十六进制串）该行拒绝，避免把无法校验的凭据写入生产库。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 从外部目录自动落人员 | [目录同步与供给](../protocols/provisioning.md) |
| 属性进入令牌与断言 | [OIDC 与 OAuth 2.0](../protocols/oidc.md) |
| 注册页字段与自注册开关 | [登录页定制](../brand/login-pages.md) |
