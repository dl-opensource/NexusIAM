-- =====================================================================
-- NexusIAM v1.0 - Schema 07: 品牌、登录页配置与消息模板中心
-- =====================================================================

-- 品牌配置（草稿与发布版本分离，按租户隔离）
CREATE TABLE IF NOT EXISTS nxi_brand_config (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    platform_name       VARCHAR(128)    NOT NULL DEFAULT 'NexusIAM',
    short_name          VARCHAR(64)     DEFAULT NULL,
    slogan              VARCHAR(255)    DEFAULT NULL,
    copyright_text      VARCHAR(255)    DEFAULT NULL,
    logo_light_asset_id BIGINT UNSIGNED DEFAULT NULL,
    logo_dark_asset_id  BIGINT UNSIGNED DEFAULT NULL,
    favicon_asset_id    BIGINT UNSIGNED DEFAULT NULL,
    email_logo_asset_id BIGINT UNSIGNED DEFAULT NULL,
    primary_color       VARCHAR(16)     NOT NULL DEFAULT '#111111',
    secondary_color     VARCHAR(16)     NOT NULL DEFAULT '#666666',
    success_color       VARCHAR(16)     NOT NULL DEFAULT '#237804',
    warning_color       VARCHAR(16)     NOT NULL DEFAULT '#ad6800',
    error_color         VARCHAR(16)     NOT NULL DEFAULT '#a8071a',
    color_scheme        VARCHAR(16)     NOT NULL DEFAULT 'LIGHT' COMMENT 'LIGHT/DARK/AUTO',
    border_radius       INT             NOT NULL DEFAULT 2,
    font_family         VARCHAR(128)    DEFAULT NULL,
    theme_preset        VARCHAR(32)     DEFAULT NULL COMMENT '内置预设 code；NULL=出厂黑白基线。只存枚举标量，完整 token 契约在前端代码内按 code 查表，发布主题快照不含任意 CSS/JS',
    theme_tokens        JSON            DEFAULT NULL COMMENT 'Design Token 覆盖，编译为 CSS 变量',
    login_background_type VARCHAR(16)   NOT NULL DEFAULT 'COLOR' COMMENT 'COLOR/GRADIENT/IMAGE，登录背景只有这三种；VIDEO 未实现',
    login_background_value VARCHAR(512) DEFAULT NULL,
    login_background_asset_id BIGINT UNSIGNED DEFAULT NULL,
    console_layout      VARCHAR(16)     NOT NULL DEFAULT 'SIDE' COMMENT 'SIDE/TOP/MIX',
    footer_links        JSON            DEFAULT NULL COMMENT '隐私政策、服务条款等链接',
    custom_css          MEDIUMTEXT      DEFAULT NULL,
    custom_js           MEDIUMTEXT      DEFAULT NULL,
    custom_head_html    MEDIUMTEXT      DEFAULT NULL,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    updated_by          VARCHAR(64)     DEFAULT NULL,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_brand_tenant (tenant_id, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='品牌配置（当前生效值）';

-- 登录/注册页配置
CREATE TABLE IF NOT EXISTS nxi_login_page_config (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    page_type           VARCHAR(16)     NOT NULL DEFAULT 'LOGIN' COMMENT 'LOGIN/REGISTER/FORGOT/MFA/CONSENT',
    -- -----------------------------------------------------------------
    -- 本表只负责「这一个页面类型自己的版式与文案」。平台名称、Logo、登录背景、
    -- 版权与页脚链接都不在这里 —— 它们只在 nxi_brand_config 有一份，登录页快照里
    -- 出现的那些同名字段是后端从品牌复制过来的只读副本，在本表改不动。
    --
    -- 各 page_type 实际生效的列范围也不同（控制台预览会画完整外壳，容易让人误判）：
    --   LOGIN / REGISTER ：以下全部列都生效，门户为它们各渲染一套外壳；
    --   FORGOT / MFA     ：门户里它们是登录页流程内的步骤，外壳沿用 LOGIN 那份配置，
    --                     因此只有 title_text / subtitle_text / submit_button_text /
    --                     i18n_overrides 生效，版式与元素开关不起作用；
    --   CONSENT          ：服务端渲染的授权页，只取版式与文案，不跑门户前端。
    -- -----------------------------------------------------------------
    layout              VARCHAR(24)     NOT NULL DEFAULT 'CENTER_CARD'
        COMMENT 'CENTER_CARD/SPLIT_SCREEN/FULLSCREEN/MINIMAL',
    split_ratio         INT             NOT NULL DEFAULT 50,
    split_image_asset_id BIGINT UNSIGNED DEFAULT NULL,
    show_logo           TINYINT         NOT NULL DEFAULT 1 COMMENT '开关本身在本表，但 Logo 图在品牌配置里维护',
    show_slogan         TINYINT         NOT NULL DEFAULT 0 COMMENT '副标题（品牌标语）是否显示；文案内容在品牌配置里',
    show_background     TINYINT         NOT NULL DEFAULT 1 COMMENT '只控制显不显示；背景类型与背景值在品牌配置里',
    show_language_switch TINYINT        NOT NULL DEFAULT 1,
    show_theme_switch   TINYINT         NOT NULL DEFAULT 0,
    show_footer         TINYINT         NOT NULL DEFAULT 1,
    title_text          VARCHAR(128)    DEFAULT NULL,
    subtitle_text       VARCHAR(255)    DEFAULT NULL,
    submit_button_text  VARCHAR(64)     DEFAULT NULL,
    register_link_text  VARCHAR(64)     DEFAULT NULL,
    forgot_link_text    VARCHAR(64)     DEFAULT NULL,
    -- 登录方式开关
    enable_password     TINYINT         NOT NULL DEFAULT 1,
    enable_sms_otp      TINYINT         NOT NULL DEFAULT 0,
    enable_email_otp    TINYINT         NOT NULL DEFAULT 1,
    enable_passkey      TINYINT         NOT NULL DEFAULT 1,
    enable_social       TINYINT         NOT NULL DEFAULT 0,
    enable_enterprise_sso TINYINT       NOT NULL DEFAULT 0,
    enable_magic_link   TINYINT         NOT NULL DEFAULT 0,
    enable_captcha      TINYINT         NOT NULL DEFAULT 0,
    default_method      VARCHAR(24)     NOT NULL DEFAULT 'PASSWORD',
    method_order        VARCHAR(255)    DEFAULT NULL COMMENT '登录方式排序',
    -- 社交登录按钮（顺序即展示顺序）
    social_providers    JSON            DEFAULT NULL COMMENT '[{idpCode,label,icon,sort,enabled}]',
    -- 注册页字段配置
    register_fields     JSON            DEFAULT NULL COMMENT '字段可见性/必填/顺序',
    allow_self_register TINYINT         NOT NULL DEFAULT 0,
    register_need_verify TINYINT        NOT NULL DEFAULT 1,
    -- 只对「注册后需验证」为开时有意义：验证码只证明联系方式归属，这一列决定证明之后谁放行。
    -- 0 = 账号停在待激活等管理员点「激活」（历史行为），1 = 核验通过即活跃、注册完可直接登录。
    -- 出厂取 0：新列一旦默认 1，等价于把所有存量租户的「人工放行」静默改成「自动放行」。
    register_auto_activate TINYINT      NOT NULL DEFAULT 0 COMMENT '核验通过后是否直接置 ACTIVE：0=停在待激活 1=直接可登录',
    register_captcha    TINYINT         NOT NULL DEFAULT 0,
    agreement_required  TINYINT         NOT NULL DEFAULT 0,
    agreement_text      VARCHAR(1024)   DEFAULT NULL,
    agreement_links     JSON            DEFAULT NULL,
    -- 高级
    custom_css          MEDIUMTEXT      DEFAULT NULL,
    custom_js           MEDIUMTEXT      DEFAULT NULL,
    custom_html_top     MEDIUMTEXT      DEFAULT NULL,
    custom_html_bottom  MEDIUMTEXT      DEFAULT NULL,
    i18n_overrides      JSON            DEFAULT NULL COMMENT '多语言文案覆盖',
    mobile_optimized    TINYINT         NOT NULL DEFAULT 1,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    updated_by          VARCHAR(64)     DEFAULT NULL,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_login_page (tenant_id, page_type, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='登录/注册页配置';

-- 配置版本（草稿 → 预览 → 发布 → 回滚）
CREATE TABLE IF NOT EXISTS nxi_config_version (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    config_type         VARCHAR(24)     NOT NULL COMMENT 'BRAND/LOGIN_PAGE/MSG_TEMPLATE/THEME',
    config_key          VARCHAR(64)     NOT NULL COMMENT '如 LOGIN/REGISTER/BRAND/模板code/主题code',
    version             INT             NOT NULL,
    state               VARCHAR(16)     NOT NULL DEFAULT 'DRAFT' COMMENT 'DRAFT/PUBLISHED/ARCHIVED',
    snapshot            JSON            NOT NULL COMMENT '配置全量快照',
    change_note         VARCHAR(512)    DEFAULT NULL,
    published_at        DATETIME        DEFAULT NULL,
    published_by        VARCHAR(64)     DEFAULT NULL,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by          VARCHAR(64)     DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_cfg_version (tenant_id, config_type, config_key, version),
    KEY idx_cfg_state (tenant_id, config_type, config_key, state)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='配置版本与发布历史';

-- 自定义域名
CREATE TABLE IF NOT EXISTS nxi_custom_domain (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    domain              VARCHAR(255)    NOT NULL,
    purpose             VARCHAR(16)     NOT NULL DEFAULT 'LOGIN' COMMENT 'LOGIN/API/CONSOLE',
    ssl_mode            VARCHAR(16)     NOT NULL DEFAULT 'MANUAL' COMMENT 'MANUAL/ACME/NONE',
    certificate_pem     TEXT            DEFAULT NULL,
    private_key_cipher  TEXT            DEFAULT NULL,
    cert_not_before     DATETIME        DEFAULT NULL,
    cert_not_after      DATETIME        DEFAULT NULL,
    cname_target        VARCHAR(255)    DEFAULT NULL COMMENT '需要 CNAME 指向的地址',
    verify_token        VARCHAR(64)     DEFAULT NULL,
    verified            TINYINT         NOT NULL DEFAULT 0,
    verified_at         DATETIME        DEFAULT NULL,
    is_primary          TINYINT         NOT NULL DEFAULT 0,
    status              VARCHAR(16)     NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING/ACTIVE/EXPIRED/DISABLED',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_domain (domain, (IF(deleted = 0, 0, NULL))),
    KEY idx_domain_tenant (tenant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='自定义域名与证书';

-- 消息模板中心（邮件/短信/站内信/Webhook 卡片）
CREATE TABLE IF NOT EXISTS nxi_msg_template (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    code                VARCHAR(64)     NOT NULL,
    name                VARCHAR(128)    NOT NULL,
    channel             VARCHAR(16)     NOT NULL COMMENT 'EMAIL/SMS/INBOX/WEBHOOK',
    scene               VARCHAR(32)     NOT NULL
        COMMENT 'REGISTER_VERIFY/PASSWORD_RESET/MFA_CODE/MAGIC_LINK/PERMISSION_CHANGE/ACCESS_REVIEW/ANOMALY_LOGIN/ALERT/NOTIFY/WELCOME/DELEGATION',
    subject_template    VARCHAR(512)    DEFAULT NULL COMMENT '邮件/站内信标题模板',
    content_template    MEDIUMTEXT      NOT NULL COMMENT 'HTML 或文本正文模板',
    blocks_json         JSON            DEFAULT NULL COMMENT '可视化编辑器的结构化块，用于拖拽编辑回显',
    content_type        VARCHAR(16)     NOT NULL DEFAULT 'HTML' COMMENT 'HTML/TEXT/MARKDOWN/CARD',
    editor_mode         VARCHAR(16)     NOT NULL DEFAULT 'VISUAL' COMMENT 'VISUAL/SOURCE',
    variables           JSON            DEFAULT NULL COMMENT '可用变量清单及说明',
    default_locale      VARCHAR(16)     NOT NULL DEFAULT 'zh-CN',
    inherit_brand       TINYINT         NOT NULL DEFAULT 1 COMMENT '自动继承品牌 Logo/主题色/页脚',
    footer_enabled      TINYINT         NOT NULL DEFAULT 1,
    unsubscribe_enabled TINYINT         NOT NULL DEFAULT 0,
    sms_sign_name       VARCHAR(32)     DEFAULT NULL,
    sms_tpl_id          VARCHAR(64)     DEFAULT NULL COMMENT '第三方短信平台模板ID',
    current_version     INT             NOT NULL DEFAULT 1,
    system_builtin      TINYINT         NOT NULL DEFAULT 0,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by          VARCHAR(64)     DEFAULT NULL,
    updated_by          VARCHAR(64)     DEFAULT NULL,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_tpl_code (tenant_id, code, (IF(deleted = 0, 0, NULL))),
    KEY idx_tpl_scene (tenant_id, channel, scene)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='消息模板';

-- 模板多语言版本
CREATE TABLE IF NOT EXISTS nxi_msg_template_i18n (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    template_id         BIGINT UNSIGNED NOT NULL,
    locale              VARCHAR(16)     NOT NULL,
    subject_template    VARCHAR(512)    DEFAULT NULL,
    content_template    MEDIUMTEXT      NOT NULL,
    blocks_json         JSON            DEFAULT NULL,
    current_version     INT             NOT NULL DEFAULT 1,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_tpl_i18n (template_id, locale, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='模板多语言版本';

-- 模板版本历史
CREATE TABLE IF NOT EXISTS nxi_msg_template_version (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    template_id         BIGINT UNSIGNED NOT NULL,
    locale              VARCHAR(16)     NOT NULL DEFAULT 'zh-CN',
    version             INT             NOT NULL,
    subject_template    VARCHAR(512)    DEFAULT NULL,
    content_template    MEDIUMTEXT      NOT NULL,
    blocks_json         JSON            DEFAULT NULL,
    change_note         VARCHAR(512)    DEFAULT NULL,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by          VARCHAR(64)     DEFAULT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_tpl_version (template_id, locale, version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='模板版本历史';

-- 邮件发送配置（SMTP / 服务商）
CREATE TABLE IF NOT EXISTS nxi_mail_config (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    provider            VARCHAR(24)     NOT NULL DEFAULT 'SMTP' COMMENT 'SMTP/SENDGRID/ALIYUN_DM/TENCENT_SES',
    host                VARCHAR(255)    DEFAULT NULL,
    port                INT             DEFAULT NULL,
    username            VARCHAR(255)    DEFAULT NULL,
    password_cipher     VARCHAR(1024)   DEFAULT NULL,
    use_ssl             TINYINT         NOT NULL DEFAULT 0,
    use_starttls        TINYINT         NOT NULL DEFAULT 1,
    from_address        VARCHAR(255)    NOT NULL,
    from_name           VARCHAR(128)    DEFAULT NULL,
    reply_to            VARCHAR(255)    DEFAULT NULL,
    api_key_cipher      VARCHAR(1024)   DEFAULT NULL COMMENT '服务商 API Key',
    api_endpoint        VARCHAR(255)    DEFAULT NULL,
    region              VARCHAR(64)     DEFAULT NULL,
    daily_limit         INT             NOT NULL DEFAULT 0,
    rate_per_minute     INT             NOT NULL DEFAULT 0,
    connection_timeout_ms INT           NOT NULL DEFAULT 5000,
    read_timeout_ms     INT             NOT NULL DEFAULT 10000,
    is_default          TINYINT         NOT NULL DEFAULT 0,
    last_test_at        DATETIME        DEFAULT NULL,
    last_test_result    VARCHAR(16)     DEFAULT NULL,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    KEY idx_mail_tenant (tenant_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='邮件发送配置';

-- 短信通道配置
CREATE TABLE IF NOT EXISTS nxi_sms_config (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    provider            VARCHAR(24)     NOT NULL DEFAULT 'ALIYUN' COMMENT 'ALIYUN/TENCENT/HUAWEI/CUSTOM',
    access_key_cipher   VARCHAR(1024)   DEFAULT NULL,
    access_secret_cipher VARCHAR(1024)  DEFAULT NULL,
    endpoint            VARCHAR(255)    DEFAULT NULL,
    region              VARCHAR(64)     DEFAULT NULL,
    sign_name           VARCHAR(64)     DEFAULT NULL,
    extra               JSON            DEFAULT NULL,
    is_default          TINYINT         NOT NULL DEFAULT 0,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    KEY idx_sms_tenant (tenant_id, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='短信通道配置';

-- 消息发送日志
CREATE TABLE IF NOT EXISTS nxi_msg_send_log (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    channel             VARCHAR(16)     NOT NULL COMMENT 'EMAIL/SMS/INBOX/WEBHOOK',
    template_code       VARCHAR(64)     DEFAULT NULL,
    template_id         BIGINT UNSIGNED DEFAULT NULL,
    scene               VARCHAR(32)     DEFAULT NULL,
    locale              VARCHAR(16)     DEFAULT NULL,
    recipient           VARCHAR(255)    NOT NULL,
    recipient_name      VARCHAR(128)    DEFAULT NULL,
    subject             VARCHAR(512)    DEFAULT NULL,
    content_digest      VARCHAR(64)     DEFAULT NULL,
    provider            VARCHAR(24)     DEFAULT NULL,
    provider_message_id VARCHAR(255)    DEFAULT NULL,
    status              VARCHAR(16)     NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING/SENT/DELIVERED/FAILED/BOUNCED/READ',
    attempt_count       INT             NOT NULL DEFAULT 0,
    error_code          VARCHAR(64)     DEFAULT NULL,
    error_message       VARCHAR(1024)   DEFAULT NULL,
    variables           JSON            DEFAULT NULL,
    related_event_id    VARCHAR(64)     DEFAULT NULL,
    sent_at             DATETIME        DEFAULT NULL,
    delivered_at        DATETIME        DEFAULT NULL,
    read_at             DATETIME        DEFAULT NULL,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_msg_log_time (tenant_id, created_at),
    KEY idx_msg_log_status (status, created_at),
    KEY idx_msg_log_recipient (recipient(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='消息发送日志';

-- 站内信
CREATE TABLE IF NOT EXISTS nxi_inbox_message (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    user_id             BIGINT UNSIGNED NOT NULL,
    category            VARCHAR(32)     NOT NULL DEFAULT 'SYSTEM' COMMENT 'SYSTEM/SECURITY/APPROVAL/NOTIFY',
    title               VARCHAR(255)    NOT NULL,
    content             TEXT            NOT NULL,
    level               VARCHAR(16)     NOT NULL DEFAULT 'INFO',
    link_url            VARCHAR(512)    DEFAULT NULL,
    biz_type            VARCHAR(32)     DEFAULT NULL,
    biz_id              VARCHAR(64)     DEFAULT NULL,
    read_flag           TINYINT         NOT NULL DEFAULT 0,
    read_at             DATETIME        DEFAULT NULL,
    send_log_id         BIGINT UNSIGNED DEFAULT NULL,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    KEY idx_inbox_user (user_id, read_flag, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='站内信';

-- 多语言文案
CREATE TABLE IF NOT EXISTS nxi_i18n_message (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL DEFAULT 0 COMMENT '0 表示平台内置文案',
    locale          VARCHAR(16)     NOT NULL,
    namespace       VARCHAR(64)     NOT NULL DEFAULT 'common' COMMENT 'common/login/register/console/email',
    msg_key         VARCHAR(128)    NOT NULL,
    msg_value       VARCHAR(1024)   NOT NULL,
    description     VARCHAR(255)    DEFAULT NULL,
    system_builtin  TINYINT         NOT NULL DEFAULT 0,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_i18n (tenant_id, locale, namespace, msg_key, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='多语言文案';

-- 文件资产（Logo / 背景图 / 导出报表）
CREATE TABLE IF NOT EXISTS nxi_file_asset (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL DEFAULT 0,
    asset_key       VARCHAR(128)    NOT NULL COMMENT '业务标识，如 logo-light',
    original_name   VARCHAR(255)    NOT NULL,
    storage_type    VARCHAR(16)     NOT NULL DEFAULT 'LOCAL' COMMENT 'LOCAL/MINIO/OSS/COS/S3',
    bucket          VARCHAR(128)    DEFAULT NULL,
    object_key      VARCHAR(512)    NOT NULL,
    url             VARCHAR(1024)   DEFAULT NULL,
    content_type    VARCHAR(128)    NOT NULL,
    size_bytes      BIGINT          NOT NULL DEFAULT 0,
    width           INT             DEFAULT NULL,
    height          INT             DEFAULT NULL,
    checksum        VARCHAR(128)    DEFAULT NULL,
    purpose         VARCHAR(32)     DEFAULT NULL COMMENT 'LOGO/FAVICON/BACKGROUND/EMAIL_LOGO/EXPORT/AVATAR',
    variants        JSON            DEFAULT NULL COMMENT '自动裁剪的多尺寸变体',
    public_read     TINYINT         NOT NULL DEFAULT 1,
    uploaded_by     VARCHAR(64)     DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    KEY idx_asset_key (tenant_id, asset_key, purpose),
    KEY idx_asset_purpose (purpose)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='文件资产';

-- Webhook 订阅
CREATE TABLE IF NOT EXISTS nxi_webhook (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    name                VARCHAR(128)    NOT NULL,
    description         VARCHAR(512)    DEFAULT NULL,
    url                 VARCHAR(512)    NOT NULL,
    http_method         VARCHAR(8)      NOT NULL DEFAULT 'POST',
    events              VARCHAR(1024)   NOT NULL COMMENT '订阅的事件类型，逗号分隔或 *',
    content_type        VARCHAR(32)     NOT NULL DEFAULT 'application/json',
    secret_cipher       VARCHAR(1024)   DEFAULT NULL COMMENT 'HMAC 签名密钥',
    signature_algorithm VARCHAR(16)     NOT NULL DEFAULT 'SHA256' COMMENT 'SHA256/SM3',
    signature_header    VARCHAR(64)     NOT NULL DEFAULT 'X-NexusIAM-Signature',
    headers             JSON            DEFAULT NULL COMMENT '自定义请求头',
    include_detail      TINYINT         NOT NULL DEFAULT 1,
    filter_expression   TEXT            DEFAULT NULL COMMENT '事件过滤表达式',
    retry_max           INT             NOT NULL DEFAULT 5,
    retry_backoff_seconds INT           NOT NULL DEFAULT 30,
    timeout_ms          INT             NOT NULL DEFAULT 10000,
    rate_limit_per_minute INT           NOT NULL DEFAULT 0,
    ip_allow_list       VARCHAR(512)    DEFAULT NULL,
    enabled             TINYINT         NOT NULL DEFAULT 1,
    last_delivery_at    DATETIME        DEFAULT NULL,
    last_delivery_status VARCHAR(16)    DEFAULT NULL,
    failure_count       INT             NOT NULL DEFAULT 0,
    auto_disabled       TINYINT         NOT NULL DEFAULT 0,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by          VARCHAR(64)     DEFAULT NULL,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    KEY idx_webhook_tenant (tenant_id, enabled)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Webhook 订阅';

-- Webhook 投递记录
CREATE TABLE IF NOT EXISTS nxi_webhook_delivery (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    webhook_id          BIGINT UNSIGNED NOT NULL,
    event_id            VARCHAR(64)     NOT NULL,
    event_type          VARCHAR(64)     NOT NULL,
    delivery_no         INT             NOT NULL DEFAULT 1 COMMENT '第几次投递',
    request_payload     MEDIUMTEXT      DEFAULT NULL,
    request_headers     JSON            DEFAULT NULL,
    response_status     INT             DEFAULT NULL,
    response_body       TEXT            DEFAULT NULL,
    signature           VARCHAR(255)    DEFAULT NULL,
    status              VARCHAR(16)     NOT NULL DEFAULT 'PENDING' COMMENT 'PENDING/SUCCESS/FAILED/DEAD/SKIPPED',
    error_message       VARCHAR(1024)   DEFAULT NULL,
    duration_ms         INT             NOT NULL DEFAULT 0,
    next_retry_at       DATETIME        DEFAULT NULL,
    locked_until        DATETIME        DEFAULT NULL COMMENT '重试认领租约到期时刻；到期自动回到可见状态，领取后进程被杀不会丢重试',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_delivery_webhook (webhook_id, created_at),
    KEY idx_delivery_event (event_id),
    KEY idx_delivery_retry (status, next_retry_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='Webhook 投递记录';
