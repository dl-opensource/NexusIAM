package com.nexusiam.app.catalog;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 应用接入模板目录：把常见应用的配置固化成可选项。
 *
 * <p>分两层。下层 {@link Archetype} 是<b>接入形态</b>，只承载 IAM 这一侧能确定正确的取值：
 * 协议、授权类型、scope、客户端认证方式、PKCE 与同意页开关，由 {@code OidcClientRegistrar}
 * 校验并执行。上层 {@link AppTemplate} 是<b>具名应用</b>，把应用映射到一种形态，外加回调地址线索。</p>
 *
 * <p><b>回调地址是线索，不是权威值。</b>第三方应用的回调路径由对方版本与部署方式决定，
 * 错误路径写进白名单不会报错，只在跳转时失败。因此 {@link AppTemplate#redirectUriHints()}
 * 一律带 {@code {host}} 占位符，控制台渲染成待核对的参考文本、<b>不自动写进回调白名单</b>，
 * 由管理员对照应用官方文档确认后填写。自动预填的只有下层可担保的键。</p>
 *
 * <p>纯静态目录，不建表：模板是产品知识而非租户数据，随代码版本走才能保证「界面上能选」
 * 与「后端认得」一致，与 {@code BuiltInCatalog} 同一理由，也不需要手工 DDL。</p>
 */
public final class AppTemplateCatalog {

    private AppTemplateCatalog() {
    }

    /**
     * 一种接入形态。
     *
     * @param protocol                    协议，取 {@code AppProtocol} 认得的字面量
     * @param grantTypes                  授权类型；null 表示该协议不读这个键（SAML / CAS）
     * @param scopes                      允许的 scope；null 表示不写这个键、由后端取默认值
     * @param clientAuthenticationMethods 客户端认证方式；{@code none} 必须单独出现
     * @param requireProofKey             是否强制 PKCE；null 表示该协议不读这个键
     * @param requireAuthorizationConsent 是否要求同意页；null 表示该协议不读这个键
     * @param notes                       选了这个形态之后必须知道的后果，逐条渲染在表单里
     */
    public record Archetype(String code, String name, String description, String protocol,
                            List<String> grantTypes, List<String> scopes,
                            List<String> clientAuthenticationMethods,
                            Boolean requireProofKey, Boolean requireAuthorizationConsent,
                            List<String> notes) {
    }

    /**
     * 一个具名应用模板。
     *
     * @param archetype        指向 {@link Archetype#code()}，配置全部由那一层提供
     * @param redirectUriHints 回调地址线索，带 {@code {host}} 占位符，<b>需按应用官方文档核对</b>
     */
    public record AppTemplate(String code, String name, String category, String description,
                              String archetype, List<String> redirectUriHints, List<String> notes) {
    }

    private static final List<String> USER_SCOPES = List.of("openid", "profile", "email");
    private static final List<String> CODE_FLOW = List.of("authorization_code", "refresh_token");
    private static final List<String> PUBLIC_CLIENT = List.of("none");
    private static final List<String> CONFIDENTIAL_CLIENT = List.of("client_secret_basic");

    /**
     * 浏览器里跑的公共客户端。刷新令牌可以给：{@code OidcClientRegistrar.tokenSettings} 显式设了
     * {@code reuseRefreshTokens(false)}，刷新令牌每次都轮换，符合 OAuth 2.0 BCP 对公共客户端的要求。
     * 同意页关闭是因为这类应用通常是自研第一方，每次登录弹出同意页只会得到用户的机械确认。
     */
    public static final Archetype SPA = new Archetype(
            "SPA_PKCE", "单页应用（浏览器）",
            "React / Vue / Angular 等纯前端应用，代码跑在浏览器里，存不住密钥",
            "OIDC", CODE_FLOW, USER_SCOPES, PUBLIC_CLIENT, true, false,
            List.of("公共客户端没有 client_secret，安全性全靠 PKCE，不要为了「看起来更安全」改回机密客户端",
                    "回调地址必须是前端路由，且要与前端 OIDC 库里配置的 redirect_uri 逐字一致"));

    /**
     * 服务端渲染 / 有后端的 Web 应用。
     *
     * <p>PKCE 缺省不开：机密客户端本身持有密钥，而一部分存量服务端 OIDC 库不发 code_challenge，
     * 默认开启会使它们在换取令牌时直接失败。客户端库支持 PKCE 时建议手工开启，
     * 该建议写入 notes，不由平台代替管理员作出可能破坏对接的决定。</p>
     */
    public static final Archetype WEB = new Archetype(
            "WEB_SERVER", "服务端 Web 应用",
            "有自己后端的应用，密钥保存在服务端，授权码由后端换取令牌",
            "OIDC", CODE_FLOW, USER_SCOPES, CONFIDENTIAL_CLIENT, false, true,
            List.of("client_secret 只在创建成功的那一次响应里出现，之后接口都取不回明文，请当场存进密钥管理",
                    "客户端库支持 PKCE 时建议把「强制 PKCE」也打开，可额外挡住授权码截获"));

    /** 原生移动端 / 桌面端。RFC 8252 的组合：公共客户端 + PKCE + 系统浏览器，刷新令牌用于免重复登录。 */
    public static final Archetype NATIVE = new Archetype(
            "NATIVE_APP", "移动端 / 桌面客户端",
            "iOS / Android / 桌面应用，用系统浏览器完成授权后回跳到应用",
            "OIDC", CODE_FLOW, USER_SCOPES, PUBLIC_CLIENT, true, false,
            List.of("回跳用私有 URL Scheme 或 App Links，不要内嵌 WebView 收口令",
                    "回调地址是 scheme 形态（如 com.example.app:/oauth2redirect），不是 https 网址"));

    /**
     * 机器对机器。协议取 {@code API} 而不是 OIDC：{@code OidcClientRegistrar.resolveGrantTypes}
     * 对 API 协议的缺省授权类型就是 client_credentials，这是本项目给无人参与调用预留的那一档。
     * scope 刻意不给：没有用户上下文时取值由下游 API 自己的约定决定，代为猜测一个名字
     * 只会产生一个无消费方的配置值。
     */
    public static final Archetype M2M = new Archetype(
            "M2M", "机器对机器（服务间调用）",
            "后端服务、定时任务、CI 流水线，没有用户参与，用客户端凭据直接换令牌",
            "API", List.of("client_credentials"), null, CONFIDENTIAL_CLIENT, false, false,
            List.of("客户端凭据模式没有用户上下文，令牌里不会有 sub 指向的人，不要用它做「代表某用户」的调用",
                    "scope 留空即取后端默认值；下游 API 若有自己的 scope 约定，按那份约定填"));

    /**
     * 输入受限设备。设备码流程没有浏览器重定向，无法使用 PKCE，因此不开；
     * 同意页开启：用户在另一台设备上确认授权，该确认是本流程的必要环节。
     */
    public static final Archetype DEVICE = new Archetype(
            "DEVICE_INPUT", "输入受限设备 / CLI",
            "电视、车机、IoT、命令行工具，在本机显示一个码，让用户去另一台设备上确认",
            "OIDC", List.of("device_code", "refresh_token"), USER_SCOPES, PUBLIC_CLIENT, false, true,
            List.of("设备码有效期默认 10 分钟，要撑住「人走到另一台设备上去输码」这段时间",
                    "用户确认页地址是 /oauth2/device_verification，需要随设备一起告知用户"));

    /** SAML 应用。协议参数不在 jwt_config 里，形态层只负责把协议选对并说清前置条件。 */
    public static final Archetype SAML = new Archetype(
            "SAML_SP", "SAML 应用",
            "走 SAML 2.0 的应用，需要先在「SAML SP」里登记服务提供方",
            "SAML2", null, null, null, null, null,
            List.of("先登记 SAML SP，再回到这里把应用绑定到它；没绑定 SP 的 SAML 应用无法发起登录",
                    "SAML 不读 OIDC 协议参数，授权类型 / scope / PKCE 这些框对本协议无效"));

    /** CAS 应用，同样先登记服务再绑定。 */
    public static final Archetype CAS = new Archetype(
            "CAS_SERVICE", "CAS 应用",
            "走 CAS 协议的存量应用，需要先在「CAS 服务」里登记 service 地址",
            "CAS", null, null, null, null, null,
            List.of("先登记 CAS 服务，再回到这里把应用绑定到它",
                    "CAS 不读 OIDC 协议参数，授权类型 / scope / PKCE 这些框对本协议无效"));

    private static final List<Archetype> ARCHETYPES = List.of(SPA, WEB, NATIVE, M2M, DEVICE, SAML, CAS);

    private static final Map<String, Archetype> BY_CODE = index();

    private static Map<String, Archetype> index() {
        Map<String, Archetype> map = new LinkedHashMap<>();
        ARCHETYPES.forEach(archetype -> map.put(archetype.code(), archetype));
        return map;
    }

    public static List<Archetype> archetypes() {
        return ARCHETYPES;
    }

    public static Archetype archetypeOf(String code) {
        return code == null ? null : BY_CODE.get(code);
    }

    private static final String CALLBACK_NOTE = "回调地址线索需按该应用官方 SSO 文档核对后再填，模板不自动写入白名单";

    /**
     * 具名应用模板。顺序即控制台展示顺序：先自研形态（最常用、也最不会错），
     * 再按场景归类第三方应用。第三方那几条只保证「形态选对」，路径正确性由管理员核对。
     */
    public static List<AppTemplate> templates() {
        return List.of(
                new AppTemplate("spa", "单页应用", "自研应用",
                        "纯前端应用，浏览器里完成授权码 + PKCE", SPA.code(),
                        List.of("https://{host}/auth/callback"), List.of(CALLBACK_NOTE)),
                new AppTemplate("web-spring", "Spring Security 应用", "自研应用",
                        "Spring Security OAuth2 Client，registrationId 填 nexusiam", WEB.code(),
                        List.of("https://{host}/login/oauth2/code/nexusiam"),
                        List.of(CALLBACK_NOTE, "路径末段是 registrationId，改名了这里也要跟着改")),
                new AppTemplate("web-generic", "服务端 Web 应用", "自研应用",
                        "任意有后端的应用，密钥留在服务端", WEB.code(),
                        List.of("https://{host}/auth/callback"), List.of(CALLBACK_NOTE)),
                new AppTemplate("native-mobile", "移动端 App", "自研应用",
                        "iOS / Android，系统浏览器授权后回跳", NATIVE.code(),
                        List.of("com.example.app:/oauth2redirect"), List.of(CALLBACK_NOTE)),
                new AppTemplate("device-cli", "命令行 / 智能设备", "自研应用",
                        "CLI、电视、车机、IoT，走设备码", DEVICE.code(),
                        List.of(), List.of("设备码流程不需要回调地址")),
                new AppTemplate("backend-service", "后端服务 / 定时任务", "自研应用",
                        "无人参与的服务间调用，客户端凭据换令牌", M2M.code(),
                        List.of(), List.of("客户端凭据流程不需要回调地址")),
                new AppTemplate("grafana", "Grafana", "运维监控",
                        "generic_oauth 对接", WEB.code(),
                        List.of("https://{host}/login/generic_oauth"), List.of(CALLBACK_NOTE)),
                new AppTemplate("zabbix", "Zabbix", "运维监控",
                        "SAML 单点登录", SAML.code(), List.of(), List.of(CALLBACK_NOTE)),
                new AppTemplate("gitlab", "GitLab", "研发协作",
                        "OmniAuth openid_connect 对接", WEB.code(),
                        List.of("https://{host}/users/auth/openid_connect/callback"), List.of(CALLBACK_NOTE)),
                new AppTemplate("jenkins", "Jenkins", "研发协作",
                        "oic-auth 插件对接", WEB.code(),
                        List.of("https://{host}/securityRealm/finishLogin"), List.of(CALLBACK_NOTE)),
                new AppTemplate("nextcloud", "Nextcloud", "办公协同",
                        "user_oidc 应用对接", WEB.code(),
                        List.of("https://{host}/apps/user_oidc/code"), List.of(CALLBACK_NOTE)),
                new AppTemplate("outline", "Outline", "办公协同",
                        "OIDC 对接", WEB.code(),
                        List.of("https://{host}/auth/oidc.callback"), List.of(CALLBACK_NOTE)),
                new AppTemplate("aliyun-ram", "阿里云 RAM 用户 SSO", "云平台",
                        "角色 / 用户 SAML SSO", SAML.code(), List.of(), List.of(CALLBACK_NOTE)),
                new AppTemplate("aws-iam", "AWS IAM Identity Center", "云平台",
                        "SAML 联邦登录", SAML.code(), List.of(), List.of(CALLBACK_NOTE)),
                new AppTemplate("cas-legacy", "存量 CAS 客户端", "存量系统",
                        "老系统按 CAS 协议接入", CAS.code(), List.of(), List.of(CALLBACK_NOTE)));
    }
}