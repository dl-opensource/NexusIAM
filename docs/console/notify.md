# 通知与集成

通知分组把「发消息」拆成模板、通道、发送记录三层，共五页：消息模板、发送日志、邮件通道、短信通道、Webhook。

## 消息模板

`/notify/templates`，权限码 `template:read`。

| 字段 | 说明 |
| --- | --- |
| `channel` | `EMAIL` / `SMS` / `INBOX` / `WEBHOOK` |
| `scene` | 业务场景，共 11 个：注册验证、密码重置、多因素验证码、魔法链接、权限变更、访问审查、异常登录、告警、委派、欢迎、通用通知 |
| `content_type` | `HTML` / `TEXT` / `MARKDOWN` / `CARD` |
| `editor_mode` | `VISUAL`（分块编排）/ `SOURCE`（源码） |
| `variables` | 模板声明的变量清单，驱动预览与测试发送的输入框 |
| `default_locale` | 默认语言 |
| `sms_sign_name` / `sms_tpl_id` | 短信侧要求的外部标识 |
| `footer_enabled` / `unsubscribe_enabled` | 品牌页脚与退订行 |

模板有版本历史与回滚，内置模板不可删除。

### 占位符语法

| 写法 | 行为 |
| --- | --- |
| `{{name}}` | 任意位置生效，包括属性与脚本片段之外 |
| `${name}` | 模板语言风格，仅替换 HTML 标签之外的裸表达式 |
| 点路径 | 传入嵌套结构时可用 |
| 未知变量 | **原样保留**（连同花括号），不静默替换为空串 |

保留原样是为了让配置错误在预览里立刻可见，而不是发出一条缺字的邮件。变量值按字面插入，不再二次扫描，避免用户姓名里含 `{{` 时触发递归替换。HTML 渠道在最后一轮对值做转义并中和占位符标记。

### 自动注入的变量

渲染前平台注入八个变量，调用方传入的同名值优先：

`platformName`、`companyName`、`logoUrl`、`primaryColor`、`copyright`、`currentYear`、`baseUrl`、`unsubscribeUrl`

此外，正文中出现 `consoleUrl`、`actionUrl`、`linkUrl`、`reviewUrl` 等链接类变量时，平台自动补全为绝对地址（站内信渠道除外），避免模板里硬编码域名。

### 邮件品牌外壳

邮件在正文外再包一层品牌外壳：Logo 或平台名、正文区、页脚（租户名、版权、退订链接）。主色取品牌配置的生效值，未配置时回落默认值。

![消息模板](../img/console-notify-templates.png)

## 发送日志

`/notify/send-logs`，权限码 `notify:read`。

每次投递的记录：渠道、场景、收件人、模板与语言、状态、失败原因、外部返回标识与时间。页面提供按渠道与状态的统计。

![发送日志](../img/console-send-logs.png)

## 邮件通道

`/notify/mail-configs`，权限码 `mail:read`。

支持 SMTP 与两家云厂商的邮件服务。主机留空即关闭邮件发送——多因素邮件验证码、密码重置、魔法链接与所有邮件通知都会失效，因此这是排查「收不到信」的第一处。

凭据字段加密存储，出参脱敏。

![邮件通道](../img/console-mail-configs.png)

## 短信通道

`/notify/sms-configs`，权限码 `sms:read`。

支持多家云短信服务与自定义网关。短信模板需要在服务商侧备案，因此本平台的模板与外部模板标识是两条线，必须同时配置。

![短信通道](../img/console-sms-configs.png)

## Webhook

`/notify/webhooks`，权限码 `webhook:read`。

出站事件订阅：选择订阅的事件类型，配置目标地址与签名密钥。投递带签名头，算法可选 SM3 或 SHA-256；失败按退避重试，台账记录每次尝试与响应。

入站侧另有同步回调端点（见[身份同步](../console/sync.md)），两者方向不同、密钥独立。

![Webhook](../img/console-webhooks.png)

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 事件类型清单 | [开放 API](../dev/open-api.md) |
| 审批与临时权限的通知触发 | [治理与合规](../console/governance.md) |
