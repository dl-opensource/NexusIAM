-- =====================================================================
-- NexusIAM v1.0 - Schema 02: 应用、认证协议与单点登录
-- =====================================================================

-- 应用注册表（统一承载 OIDC/SAML/CAS/JWT/Proxy 各类应用）
CREATE TABLE IF NOT EXISTS nxi_app (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    code                VARCHAR(64)     NOT NULL,
    name                VARCHAR(128)    NOT NULL,
    description         VARCHAR(512)    DEFAULT NULL,
    protocol            VARCHAR(16)     NOT NULL
        COMMENT 'OIDC/SAML2/CAS/JWT/PROXY/FORWARD_AUTH/OAUTH2_PROXY/API，取值以 AppProtocol 枚举为准',
    logo                VARCHAR(512)    DEFAULT NULL,
    home_url            VARCHAR(512)    DEFAULT NULL COMMENT '应用主页，用于门户点击跳转',
    category            VARCHAR(64)     DEFAULT NULL,
    sort_no             INT             NOT NULL DEFAULT 0,
    visible_in_portal   TINYINT         NOT NULL DEFAULT 1,
    -- OIDC / OAuth2
    client_id           VARCHAR(128)    DEFAULT NULL,
    -- SAML
    saml_sp_id          BIGINT UNSIGNED DEFAULT NULL,
    -- CAS
    cas_service_id      BIGINT UNSIGNED DEFAULT NULL,
    -- JWT 直发
    jwt_config          JSON            DEFAULT NULL,
    -- 通用
    authorization_mode  VARCHAR(16)     NOT NULL DEFAULT 'EXPLICIT' COMMENT 'EXPLICIT/POLICY/ALL',
    sso_initiation      VARCHAR(16)     NOT NULL DEFAULT 'SP' COMMENT 'SP/IDP/BOTH',
    mfa_policy_id       BIGINT UNSIGNED DEFAULT NULL COMMENT '逐应用 MFA 策略',
    risk_policy_id      BIGINT UNSIGNED DEFAULT NULL,
    provisioning_enabled TINYINT        NOT NULL DEFAULT 0 COMMENT 'SCIM 下游开通',
    provisioning_config JSON            DEFAULT NULL,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by          VARCHAR(64)     DEFAULT NULL,
    updated_by          VARCHAR(64)     DEFAULT NULL,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_app_code (tenant_id, code, (IF(deleted = 0, 0, NULL))),
    -- client_id 全局唯一（不是「每租户唯一」）：它是协议层的查表键，SAS 的
    -- JdbcRegisteredClientRepository 也断言至多一条。过去这里只是普通索引，唯一的约束来自
    -- AppService.existsClientId 那次裸 selectCount——无事务无锁，两个请求同时提交同一个
    -- client_id 都能通过查重。重复的后果在两条路径上还完全不同：findByClientId 的
    -- orderByDesc(id) LIMIT 1 会静默选最大 id（跨租户错误归属），而 SAS 那条会抛
    -- IllegalStateException，让两个租户同时 500。可空是有意的：SAML/CAS/JWT 应用没有 client_id，
    -- 而 MySQL 把含 NULL 的键视为互不相同，所以它们不受这条约束。
    UNIQUE KEY uk_app_client (client_id, (IF(deleted = 0, 0, NULL))),
    KEY idx_app_protocol (tenant_id, protocol)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='应用注册表';

-- 应用级 SCIM 下游开通的投递台账（出站推送）。
--
-- 一行 = 「把某个用户的当前状态推给某个应用」这一次动作。重试在**同一行**上累加 attempts，
-- 不另插新行 —— 与 nxi_webhook_delivery 的「每次尝试一行」相反。理由：Webhook 的语义是
-- 发一个事件，重发一次就是一条新事件；而开通的语义是「这个人在这个应用里的账号应该是什么样」，
-- 反复尝试收敛到同一个结果，运营要看的是「这条到底成了没有、试了几次」，
-- 每次尝试一行会让同一个人的同一次变更在列表里出现 5 行。
--
-- request_body 是**入队那一刻**的 SCIM 载荷快照。用户被逻辑删除后 nxi_user 查不到原文，
-- 而重试必须可复现同一份载荷；顺带让「投递记录」能回答「当时到底发了什么」。
CREATE TABLE IF NOT EXISTS nxi_app_provisioning_delivery (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    app_id          BIGINT UNSIGNED NOT NULL,
    app_code        VARCHAR(64)     DEFAULT NULL COMMENT '冗余编码：应用被删后投递记录仍要可读',
    user_id         BIGINT UNSIGNED NOT NULL,
    username        VARCHAR(64)     DEFAULT NULL COMMENT '冗余登录名：用户被删后投递记录仍要可读',
    event_type      VARCHAR(64)     DEFAULT NULL COMMENT '触发本次投递的身份事件；手工全量同步为 NULL',
    operation       VARCHAR(16)     NOT NULL COMMENT 'UPSERT/DEACTIVATE/DELETE',
    match_attribute VARCHAR(32)     NOT NULL COMMENT 'externalId/userName/email，取自开通参数',
    match_value     VARCHAR(255)    NOT NULL COMMENT '按 match_attribute 在下游查重的值（入队时快照）',
    request_method  VARCHAR(8)      DEFAULT NULL,
    request_url     VARCHAR(1024)   DEFAULT NULL COMMENT '出站目标；凭据只进请求头，绝不落这里',
    request_body    MEDIUMTEXT      DEFAULT NULL COMMENT 'SCIM 载荷快照',
    remote_id       VARCHAR(128)    DEFAULT NULL COMMENT '下游 resource id，重试时省掉一次查重',
    status          VARCHAR(16)     NOT NULL DEFAULT 'PENDING'
        COMMENT 'PENDING/SUCCESS/FAILED/DEAD/SKIPPED',
    attempts        INT             NOT NULL DEFAULT 0,
    response_status INT             DEFAULT NULL,
    response_body   VARCHAR(4000)   DEFAULT NULL,
    error_message   VARCHAR(1000)   DEFAULT NULL,
    duration_ms     INT             NOT NULL DEFAULT 0,
    next_retry_at   DATETIME        DEFAULT NULL COMMENT '非空且已到期即可被扫描；调度器据此挑选',
    -- 认领租约。用「清空 next_retry_at」当认领标记的代价是进程在出站途中被杀那一行就永远丢了；
    -- 这里多一列，认领后到期自动可再认领，崩溃能自愈。三条出站链路口径一致（OutboundRetryPolicy）。
    locked_until    DATETIME        DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_prov_delivery_scan (status, next_retry_at),
    KEY idx_prov_delivery_app (tenant_id, app_id, id),
    KEY idx_prov_delivery_user (tenant_id, user_id, id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='应用级 SCIM 下游开通投递台账';

-- 应用授权（哪些用户/组/角色可以 SSO 到该应用）
CREATE TABLE IF NOT EXISTS nxi_app_grant (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    app_id          BIGINT UNSIGNED NOT NULL,
    subject_type    VARCHAR(16)     NOT NULL COMMENT 'USER/GROUP/ROLE/ORG',
    subject_id      BIGINT UNSIGNED NOT NULL,
    app_role        VARCHAR(64)     DEFAULT NULL COMMENT '映射到应用内角色',
    expire_at       DATETIME        DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_by      VARCHAR(64)     DEFAULT NULL,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_app_grant (app_id, subject_type, subject_id, (IF(deleted = 0, 0, NULL))),
    KEY idx_grant_subject (subject_type, subject_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='应用授权关系';

-- SAML 2.0 服务提供方（SP）配置
CREATE TABLE IF NOT EXISTS nxi_saml_sp (
    id                      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id               BIGINT UNSIGNED NOT NULL,
    entity_id               VARCHAR(255)    NOT NULL,
    name                    VARCHAR(128)    NOT NULL,
    acs_url                 VARCHAR(512)    NOT NULL COMMENT 'AssertionConsumerService URL',
    acs_binding             VARCHAR(16)     NOT NULL DEFAULT 'POST' COMMENT 'POST/ARTIFACT',
    slo_url                 VARCHAR(512)    DEFAULT NULL,
    slo_binding             VARCHAR(16)     NOT NULL DEFAULT 'POST',
    sp_metadata             MEDIUMTEXT      DEFAULT NULL COMMENT '上传的 SP 元数据 XML',
    sp_certificate          TEXT            DEFAULT NULL COMMENT 'SP 证书（验签 LogoutRequest / AuthnRequest；未单独登记加密证书时也用它加密断言）',
    encryption_certificate_pem TEXT         DEFAULT NULL COMMENT 'SP 的加密证书（元数据里 use="encryption" 那张）；与签名证书不同时要单独存',
    name_id_format          VARCHAR(128)    NOT NULL DEFAULT 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
    sign_assertion          TINYINT         NOT NULL DEFAULT 1,
    sign_response           TINYINT         NOT NULL DEFAULT 0,
    encrypt_assertion       TINYINT         NOT NULL DEFAULT 0,
    want_authn_requests_signed TINYINT      NOT NULL DEFAULT 0,
    force_authn             TINYINT         NOT NULL DEFAULT 0,
    attribute_mapping       JSON            DEFAULT NULL COMMENT 'IAM 字段 -> SAML Attribute 映射',
    default_relay_state     VARCHAR(512)    DEFAULT NULL,
    signing_key_id          BIGINT UNSIGNED DEFAULT NULL,
    status                  VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at              DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted                 TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_saml_entity (tenant_id, entity_id, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='SAML 2.0 SP 配置';

-- CAS 服务配置
CREATE TABLE IF NOT EXISTS nxi_cas_service (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    name                VARCHAR(128)    NOT NULL,
    service_url_pattern VARCHAR(512)    NOT NULL COMMENT '允许的 service 正则',
    protocol_version    VARCHAR(8)      NOT NULL DEFAULT '3.0' COMMENT '1.0/2.0/3.0',
    logout_url          VARCHAR(512)    DEFAULT NULL,
    attribute_release   JSON            DEFAULT NULL COMMENT '允许释放的属性',
    allowed_proxies     JSON            DEFAULT NULL COMMENT '允许的 pgtUrl（代理认证）',
    sign_assertion      TINYINT         NOT NULL DEFAULT 0,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_cas_name (tenant_id, name, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='CAS 服务配置';

-- 上游身份提供方（联邦登录 / 身份代理）
CREATE TABLE IF NOT EXISTS nxi_upstream_idp (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    code                VARCHAR(64)     NOT NULL,
    name                VARCHAR(128)    NOT NULL,
    type                VARCHAR(32)     NOT NULL
        COMMENT 'OIDC/OAUTH2/SAML/CAS/LDAP/DINGTALK/FEISHU/WECOM/GOOGLE/ENTRA/GITHUB/WECHAT/QQ/WEIBO',
    logo                VARCHAR(512)    DEFAULT NULL,
    icon                VARCHAR(64)     DEFAULT NULL,
    config              JSON            NOT NULL COMMENT '协议参数（client_id/secret/issuer/metadata 等，密文存储）',
    attribute_mapping   JSON            DEFAULT NULL COMMENT '上游 claim -> IAM 字段',
    account_link_policy VARCHAR(30)     NOT NULL DEFAULT 'AUTO_BY_EMAIL'
        COMMENT 'AUTO_BY_EMAIL/FIRST_LOGIN_MANUAL/FORBIDDEN/ADMIN_ONLY',
    auto_provision      TINYINT         NOT NULL DEFAULT 1 COMMENT '首次登录自动建号',
    target_org_id       BIGINT UNSIGNED DEFAULT NULL,
    -- 上游登录后自动落到所属组织的开关。默认 OFF 保持现状，存量上游补列即可，无需回填。
    org_landing_mode    VARCHAR(16)     NOT NULL DEFAULT 'OFF'
        COMMENT 'OFF 只用 target_org_id / FIRST_ONLY 仅首次建号时挂 / FOLLOW 每次登录对齐 / PRIMARY_ONLY 只改主组织',
    org_source_id       BIGINT UNSIGNED DEFAULT NULL
        COMMENT '部门标识按哪个身份源的 external_id 反查 nxi_org（避开不同源撞号）',
    org_claim_path      VARCHAR(128)    DEFAULT NULL
        COMMENT '上游返回体里部门标识的 claim 点路径（支持数组，如 department / user.department_id）',
    default_roles       VARCHAR(512)    DEFAULT NULL,
    trusted_email_domains VARCHAR(1000) DEFAULT NULL
    COMMENT '可信邮箱域名白名单（逗号分隔，.开头含子域）；仅 AUTO_BY_EMAIL 下允许用未验证邮箱自动关联',
    jit_enabled         TINYINT         NOT NULL DEFAULT 1 COMMENT 'Just-In-Time 属性刷新',
    show_on_login_page  TINYINT         NOT NULL DEFAULT 1,
    sort_no             INT             NOT NULL DEFAULT 0,
    button_text         VARCHAR(64)     DEFAULT NULL,
    button_color        VARCHAR(16)     DEFAULT NULL,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    last_used_at        DATETIME        DEFAULT NULL,
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    created_by          VARCHAR(64)     DEFAULT NULL,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_idp_code (tenant_id, code, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='上游身份提供方';

-- 签名密钥（JWKS / SAML / JWT，支持轮换）
CREATE TABLE IF NOT EXISTS nxi_signing_key (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL DEFAULT 0 COMMENT '0 表示平台级',
    kid                 VARCHAR(64)     NOT NULL,
    algorithm           VARCHAR(16)     NOT NULL DEFAULT 'RS256' COMMENT 'RS256/RS384/RS512/ES256/SM2',
    key_usage           VARCHAR(32)     NOT NULL DEFAULT 'SIGNING' COMMENT 'SIGNING/ENCRYPTION',
    key_type            VARCHAR(16)     NOT NULL DEFAULT 'RSA' COMMENT 'RSA/EC/SM2',
    public_key_pem      TEXT            NOT NULL,
    private_key_cipher  TEXT            NOT NULL COMMENT '主密钥加密后的私钥',
    certificate_pem     TEXT            DEFAULT NULL,
    not_before          DATETIME        NOT NULL,
    not_after           DATETIME        NOT NULL,
    rotated_at          DATETIME        DEFAULT NULL,
    successor_kid       VARCHAR(64)     DEFAULT NULL,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE' COMMENT 'ACTIVE/RETIRING/RETIRED',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_signing_kid (kid, (IF(deleted = 0, 0, NULL))),
    KEY idx_signing_status (status, not_after)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='签名密钥与轮换';

-- MFA 策略（可绑定到应用；租户与平台各有一条显式默认。没有角色级绑定——mfa_policy_id 只在 nxi_app 上）
CREATE TABLE IF NOT EXISTS nxi_mfa_policy (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    name                VARCHAR(64)     NOT NULL,
    description         VARCHAR(512)    DEFAULT NULL,
    mode                VARCHAR(16)     NOT NULL DEFAULT 'ADAPTIVE' COMMENT 'ALWAYS/ADAPTIVE/NEVER/CONDITIONAL',
    enabled_factors     VARCHAR(255)    NOT NULL DEFAULT 'TOTP,EMAIL_OTP' COMMENT '允许的因子，按优先级排序',
    preferred_factor    VARCHAR(32)     DEFAULT NULL,
    risk_threshold      INT             NOT NULL DEFAULT 60 COMMENT '风险分 >= 阈值触发 MFA',
    remember_device_days INT            NOT NULL DEFAULT 30 COMMENT '可信设备免 MFA 天数',
    conditions          JSON            DEFAULT NULL COMMENT '触发条件（IP段/地理/时间/设备合规）',
    allow_recovery_code TINYINT         NOT NULL DEFAULT 1,
    enforce_enrollment  TINYINT         NOT NULL DEFAULT 0 COMMENT '未注册因子时强制引导注册',
    -- 生效解析只认这一列，不再「取 id 最小的启用行」：同租户多条 ACTIVE 时，后者让「谁生效」
    -- 变成插入顺序的巧合。NOT NULL 是必须的——MySQL 的唯一索引把多个 NULL 视为互不相同，
    -- 可空的 is_default 会允许无限条「默认」并存。
    is_default          TINYINT         NOT NULL DEFAULT 0 COMMENT '租户默认策略，同租户内至多一条',
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_mfa_policy (tenant_id, name, (IF(deleted = 0, 0, NULL))),
    UNIQUE KEY uk_mfa_default (tenant_id, (IF(is_default = 1 AND deleted = 0, 1, NULL))),
    KEY idx_mfa_default (tenant_id, is_default, status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='MFA 策略';

-- 反向代理路由（Forward Auth / OAuth2 Proxy）
CREATE TABLE IF NOT EXISTS nxi_proxy_route (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    name                VARCHAR(128)    NOT NULL,
    mode                VARCHAR(16)     NOT NULL DEFAULT 'FORWARD_AUTH' COMMENT 'FORWARD_AUTH/OAUTH2_PROXY',
    match_path_prefix   VARCHAR(255)    NOT NULL COMMENT '受保护路径前缀',
    match_host          VARCHAR(255)    DEFAULT NULL,
    upstream_url        VARCHAR(512)    DEFAULT NULL COMMENT 'OAUTH2_PROXY 模式下的后端地址',
    app_id              BIGINT UNSIGNED DEFAULT NULL COMMENT '关联应用，决定授权策略',
    required_scopes     VARCHAR(255)    DEFAULT NULL,
    required_roles      VARCHAR(255)    DEFAULT NULL,
    cookie_domain       VARCHAR(128)    DEFAULT NULL,
    session_ttl_seconds INT             NOT NULL DEFAULT 28800,
    pass_user_headers   TINYINT         NOT NULL DEFAULT 1 COMMENT '向上游注入 X-Auth-Request-* 头',
    header_mappings     JSON            DEFAULT NULL,
    strip_path          TINYINT         NOT NULL DEFAULT 0,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_proxy_route (tenant_id, name, (IF(deleted = 0, 0, NULL))),
    KEY idx_proxy_match (match_host, match_path_prefix)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='反向代理路由';

-- 协议转换网关规则（如应用只支持 CAS，上游身份源是 OIDC）
CREATE TABLE IF NOT EXISTS nxi_protocol_bridge (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    name                VARCHAR(128)    NOT NULL,
    app_id              BIGINT UNSIGNED NOT NULL COMMENT '下游应用（目标协议）',
    upstream_idp_id     BIGINT UNSIGNED NOT NULL COMMENT '上游身份源（源协议）',
    downstream_protocol VARCHAR(16)     NOT NULL,
    upstream_protocol   VARCHAR(16)     NOT NULL,
    claim_mapping       JSON            DEFAULT NULL,
    status              VARCHAR(16)     NOT NULL DEFAULT 'ACTIVE',
    created_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted             TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_bridge (tenant_id, app_id, upstream_idp_id, (IF(deleted = 0, 0, NULL)))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='协议转换网关';

-- ===== Spring Authorization Server 标准持久化表 =====
CREATE TABLE IF NOT EXISTS oauth2_registered_client (
    id                              VARCHAR(100)  NOT NULL,
    client_id                       VARCHAR(100)  NOT NULL,
    client_id_issued_at             TIMESTAMP     DEFAULT CURRENT_TIMESTAMP NOT NULL,
    client_secret                   VARCHAR(200)  DEFAULT NULL,
    client_secret_expires_at        TIMESTAMP     NULL DEFAULT NULL,
    client_name                     VARCHAR(200)  NOT NULL,
    client_authentication_methods   VARCHAR(1000) NOT NULL,
    authorization_grant_types       VARCHAR(1000) NOT NULL,
    redirect_uris                   VARCHAR(1000) DEFAULT NULL,
    post_logout_redirect_uris       VARCHAR(1000) DEFAULT NULL,
    scopes                          VARCHAR(1000) NOT NULL,
    client_settings                 VARCHAR(2000) NOT NULL,
    token_settings                  VARCHAR(2000) NOT NULL,
    PRIMARY KEY (id),
    -- client_id 上过去连普通索引都没有，而 JdbcRegisteredClientRepository.findByClientId
    -- 断言至多一条：出现重复时它抛 IllegalStateException，两个租户的授权端点同时 500，
    -- 而 client_id 就写在浏览器地址栏里，任一租户管理员都能触发。
    -- 这张表归 Spring Authorization Server 所有、没有软删除列，所以是普通唯一索引。
    UNIQUE KEY uk_orc_client_id (client_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='OAuth2/OIDC 注册客户端';

CREATE TABLE IF NOT EXISTS oauth2_authorization (
    id                              VARCHAR(100)  NOT NULL,
    registered_client_id            VARCHAR(100)  NOT NULL,
    principal_name                  VARCHAR(200)  NOT NULL,
    authorization_grant_type        VARCHAR(100)  NOT NULL,
    authorized_scopes               VARCHAR(1000) DEFAULT NULL,
    attributes                      BLOB          DEFAULT NULL,
    state                           VARCHAR(500)  DEFAULT NULL,
    authorization_code_value        BLOB          DEFAULT NULL,
    authorization_code_issued_at    TIMESTAMP     NULL DEFAULT NULL,
    authorization_code_expires_at   TIMESTAMP     NULL DEFAULT NULL,
    authorization_code_metadata     BLOB          DEFAULT NULL,
    access_token_value              BLOB          DEFAULT NULL,
    access_token_issued_at          TIMESTAMP     NULL DEFAULT NULL,
    access_token_expires_at         TIMESTAMP     NULL DEFAULT NULL,
    access_token_metadata           BLOB          DEFAULT NULL,
    access_token_type               VARCHAR(100)  DEFAULT NULL,
    access_token_scopes             VARCHAR(1000) DEFAULT NULL,
    oidc_id_token_value             BLOB          DEFAULT NULL,
    oidc_id_token_issued_at         TIMESTAMP     NULL DEFAULT NULL,
    oidc_id_token_expires_at        TIMESTAMP     NULL DEFAULT NULL,
    oidc_id_token_metadata          BLOB          DEFAULT NULL,
    oidc_id_token_claims            BLOB          DEFAULT NULL,
    refresh_token_value             BLOB          DEFAULT NULL,
    refresh_token_issued_at         TIMESTAMP     NULL DEFAULT NULL,
    refresh_token_expires_at        TIMESTAMP     NULL DEFAULT NULL,
    refresh_token_metadata          BLOB          DEFAULT NULL,
    user_code_value                 BLOB          DEFAULT NULL,
    user_code_issued_at             TIMESTAMP     NULL DEFAULT NULL,
    user_code_expires_at            TIMESTAMP     NULL DEFAULT NULL,
    user_code_metadata              BLOB          DEFAULT NULL,
    device_code_value               BLOB          DEFAULT NULL,
    device_code_issued_at           TIMESTAMP     NULL DEFAULT NULL,
    device_code_expires_at          TIMESTAMP     NULL DEFAULT NULL,
    device_code_metadata            BLOB          DEFAULT NULL,
    PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='OAuth2/OIDC 授权记录';

CREATE TABLE IF NOT EXISTS oauth2_authorization_consent (
    registered_client_id VARCHAR(100)  NOT NULL,
    principal_name       VARCHAR(200)  NOT NULL,
    authorities          VARCHAR(1000) NOT NULL,
    PRIMARY KEY (registered_client_id, principal_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='OAuth2/OIDC 用户授权同意';

-- ===== OIDC 令牌授权台账与全链路流水 =====
-- oauth2_authorization 为授权服务器的运行时状态表：仅有 PRIMARY KEY (id)，principal_name 无索引，
-- 六个令牌值为不可索引的 BLOB，且无 created_at。该结构无法支持两项治理查询：
-- 按用户列出有效令牌，以及按授权追溯各阶段及其失败点。
-- 表结构由 Spring Authorization Server 定义，首启脚本仅含 CREATE TABLE IF NOT EXISTS，
-- 无 ALTER TABLE 与运行时迁移工具，故不修改其列与索引，另建两张表按 authorization_id 关联。
-- 台账每次授权一行并 UPSERT；流水每阶段一行、append-only。两者按保留期物理清理，不使用软删。
CREATE TABLE IF NOT EXISTS nxi_oidc_token_record (
    id                      BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id               BIGINT UNSIGNED NOT NULL COMMENT '0 表示平台级：内置客户端没有对应的应用行',
    authorization_id        VARCHAR(100)    NOT NULL COMMENT 'oauth2_authorization.id',
    app_id                  BIGINT UNSIGNED DEFAULT NULL COMMENT 'nxi_app.id；内置客户端为 NULL',
    client_id               VARCHAR(100)    NOT NULL COMMENT 'OAuth2 client_id，不是 SAS 内部主键',
    app_name                VARCHAR(200)    DEFAULT NULL COMMENT '冗余应用名：应用被删后台账仍要可读',
    user_id                 BIGINT UNSIGNED DEFAULT NULL COMMENT '权威主体键；client_credentials 为 NULL',
    principal_name          VARCHAR(200)    DEFAULT NULL COMMENT '仅展示。登录名可改可复用，不得当关联键',
    grant_type              VARCHAR(100)    NOT NULL,
    scopes                  VARCHAR(1000)   DEFAULT NULL,
    session_id              VARCHAR(64)     DEFAULT NULL COMMENT '签发时的 IAM 会话，把登录与令牌串起来',
    ip                      VARCHAR(64)     DEFAULT NULL,
    user_agent              VARCHAR(512)    DEFAULT NULL,
    trace_id                VARCHAR(64)     DEFAULT NULL COMMENT '首跳的 X-Trace-Id',
    authorization_code_hash CHAR(64)        DEFAULT NULL COMMENT 'SHA-256 十六进制；令牌明文一律不落库',
    access_token_hash       CHAR(64)        DEFAULT NULL,
    refresh_token_hash      CHAR(64)        DEFAULT NULL,
    id_token_hash           CHAR(64)        DEFAULT NULL,
    device_code_hash        CHAR(64)        DEFAULT NULL,
    user_code_hash          CHAR(64)        DEFAULT NULL,
    consent_at              DATETIME(3)     DEFAULT NULL,
    code_issued_at          DATETIME(3)     DEFAULT NULL,
    code_consumed_at        DATETIME(3)     DEFAULT NULL,
    token_issued_at         DATETIME(3)     DEFAULT NULL,
    last_refreshed_at       DATETIME(3)     DEFAULT NULL,
    refresh_count           INT             NOT NULL DEFAULT 0,
    revoked_at              DATETIME(3)     DEFAULT NULL,
    revoked_by              VARCHAR(64)     DEFAULT NULL,
    revoked_reason          VARCHAR(512)    DEFAULT NULL,
    revoke_source           VARCHAR(32)     DEFAULT NULL COMMENT 'CONSOLE/RFC7009/SESSION_LINKED/USER_DISABLED/CONSENT_WITHDRAWN/APP_DELETED/PROVIDER_DEFENSE',
    expires_at              DATETIME(3)     DEFAULT NULL COMMENT 'access 与 refresh 到期时间的较大者',
    status                  VARCHAR(16)     NOT NULL DEFAULT 'PENDING_CONSENT' COMMENT 'PENDING_CONSENT/CODE_ISSUED/ACTIVE/REVOKED/REMOVED/EXPIRED',
    created_at              DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at              DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    UNIQUE KEY uk_oidc_token_authorization (authorization_id),
    KEY idx_oidc_token_tenant_time (tenant_id, created_at),
    KEY idx_oidc_token_user (tenant_id, user_id),
    KEY idx_oidc_token_app (tenant_id, app_id),
    KEY idx_oidc_token_status (tenant_id, status),
    KEY idx_oidc_token_at_hash (access_token_hash),
    KEY idx_oidc_token_session (session_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='OIDC 令牌授权台账';

CREATE TABLE IF NOT EXISTS nxi_oidc_token_event (
    id                  BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id           BIGINT UNSIGNED NOT NULL,
    authorization_id    VARCHAR(100)    DEFAULT NULL COMMENT '同意类事件没有授权行，故可空',
    app_id              BIGINT UNSIGNED DEFAULT NULL,
    client_id           VARCHAR(100)    DEFAULT NULL,
    user_id             BIGINT UNSIGNED DEFAULT NULL,
    principal_name      VARCHAR(200)    DEFAULT NULL,
    endpoint            VARCHAR(64)     DEFAULT NULL COMMENT '产生这一跳的协议端点路径',
    phase               VARCHAR(48)     NOT NULL COMMENT '取值见 OidcTokenPhases',
    result              VARCHAR(16)     NOT NULL DEFAULT 'SUCCESS' COMMENT 'SUCCESS/FAILURE/DENIED',
    trace_id            VARCHAR(64)     DEFAULT NULL COMMENT '全链路 join 键',
    session_id          VARCHAR(64)     DEFAULT NULL,
    ip                  VARCHAR(64)     DEFAULT NULL,
    user_agent          VARCHAR(512)    DEFAULT NULL,
    duration_ms         INT             DEFAULT NULL,
    detail              VARCHAR(2000)   DEFAULT NULL COMMENT 'JSON；只放 scope/grant_type/error code，绝不放声明值与令牌值',
    error_code          VARCHAR(64)     DEFAULT NULL,
    error_message       VARCHAR(1024)   DEFAULT NULL,
    created_at          DATETIME(3)     NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    PRIMARY KEY (id),
    KEY idx_oidc_event_trace (trace_id),
    KEY idx_oidc_event_auth (authorization_id, id),
    KEY idx_oidc_event_tenant_time (tenant_id, created_at),
    KEY idx_oidc_event_phase (tenant_id, phase, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='OIDC 授权链路流水';
