-- =====================================================================
-- NexusIAM v1.0 - Schema 10: 开放 API（应用授权与自定义接口）
-- =====================================================================

-- 应用 → 开放 API 权限码的绑定。
-- 开放 API 不接受控制台会话，只认应用携带的访问令牌；令牌里的 client_id 反查出应用，
-- 应用再反查出租户（nxi_app.tenant_id），因此这里必须按 app_id 而不是按用户记录授权。
-- 唯一键要带上 IF(deleted = 0, 0, NULL)：取消授权走逻辑删除，
-- 否则「先取消、再重新授予」会撞上墓碑行。
CREATE TABLE IF NOT EXISTS nxi_open_api_grant (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    app_id          BIGINT UNSIGNED NOT NULL,
    permission_code VARCHAR(128)    NOT NULL COMMENT 'IAM 权限编码，如 user:read；* 表示该租户全部开放接口',
    created_by      VARCHAR(64)     DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_open_api_grant (app_id, permission_code, (IF(deleted = 0, 0, NULL))),
    KEY idx_open_api_grant_tenant (tenant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='开放 API 应用授权';

-- 自定义开放接口：把某个出厂操作按租户自己的路径重新包装，可预置参数、可追加权限码。
-- operation_code 只能指向出厂操作目录里的编码，刻意不支持任意代码或任意 URL：
-- 一个能配置出「转发到任意内部地址」的功能就是一个 SSRF 入口。
CREATE TABLE IF NOT EXISTS nxi_open_api_custom (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    code            VARCHAR(64)     NOT NULL COMMENT '外部路径段：{method} /open/v1/custom/{code}',
    name            VARCHAR(128)    NOT NULL,
    description     VARCHAR(512)    DEFAULT NULL,
    method          VARCHAR(8)      NOT NULL DEFAULT 'GET' COMMENT 'GET/POST/PUT/PATCH/DELETE',
    operation_code  VARCHAR(64)     NOT NULL COMMENT '绑定的出厂操作编码',
    preset_params   TEXT            DEFAULT NULL COMMENT '预置参数 JSON，请求参数优先',
    permission_code VARCHAR(128)    DEFAULT NULL COMMENT '附加校验的权限码，出厂操作的权限码仍然必须满足',
    sort_no         INT             NOT NULL DEFAULT 0,
    status          VARCHAR(16)     NOT NULL DEFAULT 'ENABLED' COMMENT 'ENABLED/DISABLED',
    created_by      VARCHAR(64)     DEFAULT NULL,
    created_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at      DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    deleted         TINYINT         NOT NULL DEFAULT 0,
    PRIMARY KEY (id),
    UNIQUE KEY uk_open_api_custom (tenant_id, code, (IF(deleted = 0, 0, NULL))),
    KEY idx_open_api_custom_operation (operation_code)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COMMENT='自定义开放接口';
