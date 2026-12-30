package com.nexusiam.common.api;

/**
 * 业务错误码。区间划分：
 * 0        成功
 * 1xxx     通用/参数（含 1008 租户配额已用尽）
 * 2xxx     认证
 * 3xxx     授权
 * 4xxx     身份数据
 * 5xxx     协议/应用
 * 6xxx     策略引擎
 * 7xxx     NHI / Agent
 * 8xxx     配置/品牌/模板
 * 9xxx     系统/依赖
 */
public enum ErrorCode {

    SUCCESS(0, "成功"),

    BAD_REQUEST(1000, "请求参数有误"),
    VALIDATION_FAILED(1001, "参数校验失败"),
    NOT_FOUND(1002, "资源不存在"),
    CONFLICT(1003, "资源已存在或状态冲突"),
    OPERATION_NOT_ALLOWED(1004, "当前状态不允许该操作"),
    RATE_LIMITED(1005, "请求过于频繁，请稍后再试"),
    PAYLOAD_TOO_LARGE(1006, "上传内容超出限制"),
    UNSUPPORTED(1007, "暂不支持该操作"),
    /**
     * 租户配额用尽（用户数 / 应用数 / 存储量 / 接口速率）。
     *
     * <p>与 {@link #CONFLICT} 分开是为了让调用方能凭码判断「该扩容，不是拼错了参数」：
     * 四类配额说的是同一件事，前端要弹的是同一句「找平台管理员扩容」。</p>
     */
    QUOTA_EXCEEDED(1008, "租户配额已用尽"),

    UNAUTHENTICATED(2000, "未认证或登录状态已失效"),
    BAD_CREDENTIALS(2001, "用户名或密码错误"),
    ACCOUNT_LOCKED(2002, "账号已被锁定"),
    ACCOUNT_SUSPENDED(2003, "账号已被停用"),
    ACCOUNT_NOT_ACTIVATED(2004, "账号尚未激活"),
    ACCOUNT_OFFBOARDED(2005, "账号已注销"),
    MFA_REQUIRED(2006, "需要完成多因素认证"),
    MFA_FAILED(2007, "多因素认证失败"),
    OTP_INVALID(2008, "验证码错误或已过期"),
    OTP_SEND_FAILED(2009, "验证码发送失败"),
    PASSWORD_POLICY_VIOLATION(2010, "密码不符合策略要求"),
    PASSWORD_EXPIRED(2011, "密码已过期，请修改"),
    PASSWORD_HISTORY_CONFLICT(2012, "不能复用最近使用过的密码"),
    TOKEN_INVALID(2013, "令牌无效"),
    TOKEN_EXPIRED(2014, "令牌已过期"),
    SESSION_REVOKED(2015, "会话已被终止"),
    CAPTCHA_FAILED(2016, "人机校验失败"),
    PASSKEY_NOT_ENROLLED(2017, "尚未注册 Passkey"),
    WEBAUTHN_FAILED(2018, "WebAuthn 校验失败"),
    RECOVERY_CODE_INVALID(2019, "恢复码无效或已使用"),
    TRUSTED_DEVICE_INVALID(2020, "可信设备凭证无效"),

    FORBIDDEN(3000, "无权访问"),
    POLICY_DENIED(3001, "策略拒绝"),
    STEP_UP_REQUIRED(3002, "需要升级认证强度"),
    PERMISSION_EXPIRED(3003, "权限已过期"),
    APPROVAL_PENDING(3004, "审批尚未完成"),
    TENANT_FORBIDDEN(3005, "无权操作该租户资源"),
    SEPARATION_OF_DUTY(3006, "违反职责分离约束"),
    TENANT_EXPIRED(3007, "租户已到期"),

    USER_NOT_FOUND(4000, "用户不存在"),
    USER_EXISTS(4001, "用户已存在"),
    ORG_NOT_FOUND(4002, "组织不存在"),
    ORG_HAS_CHILDREN(4003, "存在下级组织，无法删除"),
    ORG_HAS_USERS(4004, "组织下存在用户，无法删除"),
    GROUP_NOT_FOUND(4005, "用户组不存在"),
    ID_SOURCE_CONNECT_FAILED(4006, "身份源连接失败"),
    SYNC_FAILED(4007, "同步任务执行失败"),
    TENANT_NOT_FOUND(4008, "租户不存在"),
    ATTR_SCHEMA_INVALID(4009, "扩展字段校验失败"),

    APP_NOT_FOUND(5000, "应用不存在"),
    CLIENT_NOT_FOUND(5001, "客户端不存在"),
    REDIRECT_URI_MISMATCH(5002, "回调地址不匹配"),
    SAML_REQUEST_INVALID(5003, "SAML 请求无效"),
    SAML_SP_NOT_FOUND(5004, "SAML 服务方未注册"),
    CAS_SERVICE_NOT_ALLOWED(5005, "CAS service 未授权"),
    UPSTREAM_IDP_FAILED(5006, "上游身份源认证失败"),
    ACCOUNT_LINK_FORBIDDEN(5007, "账号绑定策略不允许该操作"),
    PROTOCOL_UNSUPPORTED(5008, "协议不受支持"),

    POLICY_PARSE_ERROR(6000, "策略语法错误"),
    POLICY_EVAL_ERROR(6001, "策略求值失败"),
    POLICY_VERSION_NOT_FOUND(6002, "策略版本不存在"),

    AGENT_NOT_FOUND(7000, "Agent 不存在"),
    AGENT_SUSPENDED(7001, "Agent 已暂停"),
    TOOL_NOT_ALLOWED(7002, "Agent 无权调用该工具"),
    DELEGATION_EXCEEDED(7003, "委派权限超出授权方范围"),
    DELEGATION_REVOKED(7004, "委派已被撤销"),
    API_KEY_INVALID(7005, "API Key 无效"),
    SERVICE_ACCOUNT_DISABLED(7006, "服务账号已停用"),

    CONFIG_NOT_FOUND(8000, "配置不存在"),
    CONFIG_PUBLISH_FAILED(8001, "配置发布失败"),
    TEMPLATE_NOT_FOUND(8002, "消息模板不存在"),
    TEMPLATE_RENDER_FAILED(8003, "模板渲染失败"),
    MAIL_SEND_FAILED(8004, "邮件发送失败"),
    SMS_SEND_FAILED(8005, "短信发送失败"),
    FILE_UPLOAD_FAILED(8006, "文件上传失败"),
    FILE_TYPE_NOT_ALLOWED(8007, "文件类型不受支持"),
    DOMAIN_NOT_VERIFIED(8008, "域名尚未完成校验"),

    INTERNAL_ERROR(9000, "系统内部错误"),
    DB_ERROR(9001, "数据持久化失败"),
    CACHE_ERROR(9002, "缓存服务异常"),
    CRYPTO_ERROR(9003, "加解密失败"),
    EXTERNAL_SERVICE_ERROR(9004, "外部服务调用失败");

    private final int code;
    private final String message;

    ErrorCode(int code, String message) {
        this.code = code;
        this.message = message;
    }

    public int getCode() {
        return code;
    }

    public String getMessage() {
        return message;
    }
}
