package com.nexusiam.auth.security;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * OAuth2/OIDC scope 的中文文案表。
 *
 * <p>代码库里没有第二处 scope 描述来源：{@code nxi_app} 只存 scope 字符串，
 * {@code nxi_api_resource} 存的是内部权限点而非协议 scope，i18n 模块也没有对应命名空间，
 * 因此六个标准 OIDC scope 与本平台自造的 {@code permissions} 的说明都集中维护在这里。</p>
 *
 * <p>自定义 scope 一律不猜测语义：编造一句"读取你的订单"比只写 scope 名危险得多 ——
 * 同意页上的文案就是用户对"自己交出了什么"的全部认知，写错等于替用户签了一份他没读过的授权书。</p>
 */
final class ConsentScopeCatalog {

    /** scope 原值 + 一行标题 + 展开说明。模板只读，不参与任何标记拼接。 */
    record Scope(String value, String title, String detail) {
    }

    /**
     * 与勾选结果无关、恒定随身份信息下发的内容。
     *
     * <p>{@code SecurityConfig.ALWAYS_RETURNED_CLAIMS} 把租户、角色、组、组织列为恒定声明，
     * {@code mapUserInfo}（/userinfo）与 {@code tokenCustomizer}（id_token、access_token）都按它执行，
     * 不受 profile/email/phone 三个 scope 约束；{@code OidcClaimCatalog} 里 scope 为 null 的
     * 租户自定义字段同样无条件放行。不列出这些内容时，用户会误判取消勾选 profile 即未交出任何数据，
     * 而少报是这里唯一真正危险的方向。</p>
     */
    static final String ALWAYS_SHARED =
            "无论勾选哪些权限，应用都能获得你的账号标识、所属租户、角色、用户组与所属组织；"
                    + "管理员为该应用配置的租户自定义字段同样不受勾选影响。";

    /**
     * 平台识别的 scope 的文案：六个 OIDC 标准 scope 加上本平台自定义的 {@code permissions}。
     * 一律按代码实际放行的内容编写，不按 OIDC 标准里该 scope 通常包含的内容编写。
     *
     * <p>「另外获准」指的是应用管理员在应用表单里为该应用追加了 {@code OidcClaimCatalog} 的
     * 可选声明。追加与否是每应用一份配置，而这张表是静态的、取不到应用上下文，
     * 因此只能写成条件句。多一句限定优于把「可能有」写成「一定有」，
     * 后者等于声明用户交出了超出实际范围的数据；同样不得漏掉恒定下发的那些。</p>
     *
     * <p>{@code address} 是这里唯一「一定没有」的：邮寄地址在本平台没有任何数据来源，
     * {@code UserPrincipal.toClaims()} 不产出它，{@code OidcClaimCatalog} 的默认声明与可追加声明里
     * 都没有它，{@code SecurityConfig.releasesStandard} 也没有 address 这一族。
     * 它仍登记在这里，是因为落到兜底分支会被写成「应用自定义权限，可访问的数据以该应用说明为准」，
     * 该表述对一个不放行任何数据的标准 scope 是误导。</p>
     */
    private static final Map<String, Scope> KNOWN = new LinkedHashMap<>();

    static {
        register("openid", "确认你的身份",
                "向应用签发一个可校验的身份令牌，让它确认登录的是你本人。这一项本身不含姓名、邮箱等资料。");
        register("profile", "读取你的基本资料",
                "用户名、姓名、头像与语言偏好。若应用另外获准，还可能包括昵称、性别、出生日期与时区。");
        register("email", "读取你的邮箱地址",
                "邮箱地址。若应用另外获准，还会包括这个邮箱是否已通过验证。");
        register("address", "读取你的联系地址",
                "本平台不保存邮寄地址，勾选这一项不会额外交出任何资料。");
        register("phone", "读取你的手机号",
                "手机号码。若应用另外获准，还会包括这个号码是否已通过验证。");
        register("offline_access", "在你离线时继续访问",
                "签发长期有效的刷新令牌，应用可以在你没有登录的情况下继续代表你调用接口。");
        // 不是 OIDC 标准 scope，是本平台自造的一档：权限码属于授权数据而不是身份资料，
        // 归入 profile 一族会使一个只需姓名的客户端同时取得整份权限清单
        register("permissions", "读出你在该应用里的权限清单",
                "若应用另外获准，你的访问令牌里会带上一份权限码清单，"
                        + "写明你在该应用中被授予了哪些操作权限。这份清单只包含该应用自己的权限码，"
                        + "不包含你在本平台管理控制台里的权限。每次签发或刷新令牌时都会重新读取，"
                        + "管理员调整你的授权后，你换到的下一份令牌就会同步。");
    }

    private ConsentScopeCatalog() {
    }

    private static void register(String value, String title, String detail) {
        KNOWN.put(value, new Scope(value, title, detail));
    }

    static Scope describe(String scope) {
        Scope known = KNOWN.get(scope);
        if (known != null) {
            return known;
        }
        return new Scope(scope, "应用自定义权限",
                "该权限由接入方自行定义，可访问的数据与接口以该应用自己的说明为准。");
    }
}
