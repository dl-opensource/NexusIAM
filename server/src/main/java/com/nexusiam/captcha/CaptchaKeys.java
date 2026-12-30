package com.nexusiam.captcha;

/**
 * 本模块所有 Redis key 的统一定义。
 *
 * <p>前缀取 {@code nxi:} 而非 {@code nexusiam:}：验证码的唯一调用方是认证面
 * （{@code nxi:auth:pending:}、{@code nxi:authz:perm:}、{@code nxi:mail:rate:}），
 * 排障时这些键需要在同一前缀树下一起 {@code SCAN}。</p>
 */
public final class CaptchaKeys {

    private CaptchaKeys() {
    }

    /**
     * 答案键。租户 ID 置于 key 中而非仅置于 value 中：
     * A 租户下发的票据在 B 租户的登录表单上查不到对应键，
     * 无需额外的票据归属校验，也不存在遗漏校验的路径。
     */
    public static String answer(long tenantId, String token) {
        return "nxi:captcha:answer:" + tenantId + ":" + token;
    }

    /** 下发限流：按客户端 IP。匿名出图接口为 CPU 密集型，必须按来源限流。 */
    public static String issueByIp(String ip) {
        return "nxi:captcha:issue:ip:" + ip;
    }

    /** 下发限流：按租户。单个 IP 阈值放宽后（企业出口 NAT 场景），总量仍需租户级兜底。 */
    public static String issueByTenant(long tenantId) {
        return "nxi:captcha:issue:tenant:" + tenantId;
    }
}
