package com.nexusiam.app.catalog;

import com.nexusiam.app.support.AppProtocol;

import java.util.List;

/**
 * 应用侧接入步骤：管理员建完应用之后，「对面那个系统该怎么配」的那一半。
 *
 * <p>{@link AppTemplateCatalog} 回答「本平台这一侧该怎么填」，本目录回答相反的一侧。
 * 两者缺一不可：模板预填了协议参数，管理员仍需在自家应用的 OIDC 库 / SAML SP 设置页逐项填写，
 * 而典型错误（回调地址差一个尾斜杠、entityID 差一个字符、scope 多传一个）不会在保存时报错，
 * 只在用户登录时失败。</p>
 *
 * <p><b>步骤正文刻意不写具体 URL。</b>地址由 {@code AppOnboardingService} 从
 * {@code AuthorizationServerSettings} 与 {@code SamlIdpEndpoints} 这两个权威 bean 取，
 * 渲染在步骤上方的端点表里，正文只按名字引用。URL 随 issuer / base-url 配置变化，
 * 在正文里再拼一遍就是第二份推导，两者会不一致
 * （同 {@code SamlIdpEndpoints} 的「协议端点与管理接口不各算各的」）。</p>
 *
 * <p>纯静态目录，不建表：接入步骤是产品知识而非租户数据，随代码版本走才能保证
 * 「界面上写的」与「后端认得」一致，与 {@link AppTemplateCatalog} 同一理由。</p>
 */
public final class AppOnboardingCatalog {

    private AppOnboardingCatalog() {
    }

    /**
     * 一条接入步骤。
     *
     * @param title  动作简述，渲染成有序列表的标题
     * @param detail 为什么这么做、以及做错会看到什么现象；没有后果的步骤不值得占一行
     */
    public record Step(String title, String detail) {
    }

    /**
     * 按协议给出应用侧步骤。
     *
     * @param publicClient OIDC 家族是否为公共客户端（{@code clientAuthenticationMethods} 只含 {@code none}）。
     *                     只有这一档会改变步骤正文：公共客户端没有密钥可填，安全性全靠 PKCE。
     */
    public static List<Step> steps(AppProtocol protocol, boolean publicClient) {
        return switch (protocol) {
            case OIDC, OAUTH2_PROXY -> publicClient ? publicClientSteps() : confidentialClientSteps();
            case API -> apiSteps();
            case SAML2 -> samlSteps();
            case CAS -> casSteps();
            case JWT -> jwtSteps();
            case PROXY, FORWARD_AUTH -> proxySteps();
        };
    }

    /** 配错的排查顺序。与步骤分开：步骤是「怎么做对」，这里是「已经错了从哪查」。 */
    public static List<String> troubleshooting(AppProtocol protocol) {
        return switch (protocol) {
            case OIDC, OAUTH2_PROXY, API -> List.of(
                    "redirect_uri_mismatch：把应用侧发出的 redirect_uri 原样复制出来，与上表登记值逐字比对，"
                            + "协议、端口、路径、尾斜杠、大小写都算；本平台做的是精确匹配，不做前缀匹配",
                    "invalid_scope：应用侧请求的 scope 必须是上表登记过的子集，多一个就整次请求被拒",
                    "invalid_client：机密客户端的认证方式要与上表一致（Basic 头 vs 表单参数），"
                            + "密钥错了也是这个码；密钥丢了只能轮换，服务端存的是哈希，取不回明文",
                    "登录成功但应用说拿不到用户信息：检查 scope 里有没有 openid/profile/email，"
                            + "以及应用侧读的是 id_token 还是 userinfo 端点",
                    "验签失败：按 kid 从 jwks 端点选 key，不要硬编码公钥——签名密钥会轮换");
            case SAML2 -> List.of(
                    "SP 说「未知的 Issuer」：entityID 是字符串精确匹配的标识，差一个字符就不认；"
                            + "用上表元数据里的那个值，不要手打",
                    "断言发到了错误的地址：ACS URL 登记在「SAML 服务提供方」里，与 SP 实际接收地址必须一致",
                    "SP 说 NameID 格式不对：在 SP 记录里改 NameID 格式与属性映射，不要在应用侧凑",
                    "断言无法解密：本平台作为 IdP 不加密断言，SP 侧要关掉「要求加密断言」");
            case CAS -> List.of(
                    "service 参数不被接受：服务地址必须先在「CAS 服务」里登记，匹配是精确的",
                    "拿不到属性：用 p3/serviceValidate 而不是 validate，后者只回用户名",
                    "需要签名断言：CAS 协议本身不提供，改用 SAML 2.0");
            case JWT -> List.of(
                    "401：这个端点用当前浏览器会话认证，不是 client_credentials；"
                            + "服务端调用请改用 OIDC/API 协议的应用",
                    "开放 API 拒绝这张令牌：JWT 直发令牌不是 access_token，没有 scope 声明",
                    "令牌泄露后无法吊销：这条通道刻意没有吊销机制，只能靠短 TTL，别把它当长期凭据");
            case PROXY, FORWARD_AUTH -> List.of(
                    "网关拿到 403：判定是 fail-closed 的，没有路由命中就拒绝；"
                            + "先用「反向代理路由」页的试算确认 host + path 命中了哪条规则",
                    "放行了但后端拿不到身份头：检查路由的 header_mappings 是否配了要透传的字段",
                    "角色/权限不通过：路由的 required_roles / required_scopes 是白名单，多值之间是「或」");
        };
    }

    private static List<Step> confidentialClientSteps() {
        return List.of(
                new Step("在应用侧填「发现文档」地址，让它自己拉端点",
                        "OIDC 库都支持 discovery。逐个手填授权/令牌/userinfo 地址是错配的主要来源，"
                                + "而且密钥轮换、端点调整之后手填的那份不会跟着变"),
                new Step("填 client_id 与 client_secret",
                        "client_id 见上表。client_secret 只在创建与轮换的那一次响应里出现，"
                                + "服务端存的是哈希——关掉那个弹窗就再也取不回来，丢了只能轮换"),
                new Step("把回调地址配成与登记值逐字一致",
                        "应用侧 OIDC 库里的 redirect_uri 必须与上表登记的白名单完全相同。"
                                + "本平台做精确匹配：差一个尾斜杠、http 写成 https、端口不同，都会在换令牌那一步被拒"),
                new Step("按上表设置授权类型、scope 与客户端认证方式",
                        "scope 只能请求登记过的子集，多一个就 invalid_scope；"
                                + "认证方式（Basic 头 / 表单参数）两边必须一致，否则 invalid_client"),
                new Step("PKCE 按上表状态配置",
                        "上表显示强制开启时，应用侧必须发 code_challenge，否则授权请求直接被拒。"
                                + "显示未开启时，客户端库支持就建议打开——机密客户端也值得多这一层"),
                new Step("配置登出",
                        "RP-Initiated 登出用 end_session 端点，post_logout_redirect_uri 要在上表登记过；"
                                + "要让本平台的登出同时结束应用侧会话，在应用配置里填后端通道登出地址，"
                                + "并在应用侧实现接收 logout_token 的端点"),
                new Step("验签用 jwks 端点，按 kid 选 key",
                        "签名密钥会轮换，硬编码公钥的应用会在轮换当天全员登录失败"));
    }

    private static List<Step> publicClientSteps() {
        return List.of(
                new Step("在应用侧填「发现文档」地址",
                        "同上：让 OIDC 库自己拉端点，不要手填"),
                new Step("只填 client_id，不要找 client_secret",
                        "这是公共客户端（认证方式 none），代码跑在浏览器里存不住密钥，"
                                + "本平台不会给它签发 secret。不要为了「看起来更安全」改回机密客户端——"
                                + "把密钥放进前端等于公开它"),
                new Step("打开 PKCE（S256）",
                        "公共客户端的安全性全靠 PKCE，本平台对它强制开启。"
                                + "应用侧不发 code_challenge 的话授权请求会被直接拒绝"),
                new Step("回调地址配成前端路由，且与登记值逐字一致",
                        "这个地址是浏览器里的前端路由（例如 /auth/callback），不是后端接口；"
                                + "前端路由要能真的接住 code 与 state"),
                new Step("scope 只请求登记过的子集",
                        "多一个就 invalid_scope。刷新令牌每次都会轮换，应用侧要保存新拿到的那一张"),
                new Step("配置登出",
                        "用 end_session 端点 + 登记过的 post_logout_redirect_uri；"
                                + "纯前端应用通常只需要清掉本地令牌并跳回登录页"));
    }

    private static List<Step> apiSteps() {
        return List.of(
                new Step("用 client_credentials 换访问令牌",
                        "这是机器对机器的通道，没有用户参与、没有浏览器跳转，也不需要回调地址"),
                new Step("换令牌时必须显式传 scope",
                        "client_credentials 只把本次请求传的 scope 写进令牌，不会继承应用登记的那一份。"
                                + "一个都不传就换到一张没有 scope 声明的令牌，调用开放 API 会 401"),
                new Step("带 Bearer 调用开放 API",
                        "端点与可复制片段见「开放接口文档」页；那一页的接入指引与本应用用的是同一套凭据"),
                new Step("按调用方自己的节奏缓存令牌",
                        "令牌有有效期，过期前复用同一张，不要每次调用都换一张——"
                                + "本应用协议端点有每分钟上限，换令牌也算在内"),
                new Step("记住这张令牌代表应用而不是某个用户",
                        "控制台里某个管理员能做的事，它不一定能做；它的权限来自应用被授予的权限点"));
    }

    private static List<Step> samlSteps() {
        return List.of(
                new Step("在 SP 侧导入本平台的 IdP 元数据",
                        "用上表的元数据地址，让 SP 自己解析 entityID、SSO 地址与验签证书。"
                                + "手打 entityID 是最常见的失败原因：它是字符串精确匹配的标识"),
                new Step("在「SAML 服务提供方」里登记这个 SP",
                        "填 SP 自己的 entityID 与 ACS（断言消费）地址，然后把那条 SP 记录绑定到本应用。"
                                + "没绑定 SP 的应用发起不了 SAML 登录"),
                new Step("按 SP 的要求设置 NameID 格式与属性映射",
                        "在那条 SP 记录里配，不要在应用侧凑。NameID 取什么（邮箱/用户名/持久化 ID）"
                                + "决定 SP 用哪个字段索引它自己的本地账号"),
                new Step("决定发起方式",
                        "SP-Initiated：用户从应用点登录，跳到上表的 SSO 地址。"
                                + "IdP-Initiated：用户从本平台「我的应用」门户点图标直接进应用，"
                                + "需要把应用的发起方式设成 IDP 或 BOTH，入口地址见上表"),
                new Step("配置单点登出",
                        "SLO 地址见上表。要让应用侧的登出也结束本平台会话，SP 侧要真的发 LogoutRequest"),
                new Step("关掉 SP 侧的「要求加密断言」",
                        "本平台作为 IdP 不加密断言。SP 强制要求加密时会在收到断言后直接报错"));
    }

    private static List<Step> casSteps() {
        return List.of(
                new Step("在 CAS 客户端里填服务端根地址",
                        "根地址与 login 地址见上表。多数 CAS 客户端只要根地址，其余路径它自己拼"),
                new Step("在「CAS 服务」里登记 service 地址并绑定到本应用",
                        "应用侧发出的 service 参数必须与登记值精确匹配，未登记的地址一律拒绝——"
                                + "这是 CAS 唯一的回调白名单"),
                new Step("票据校验用 p3/serviceValidate",
                        "validate 只回用户名；要拿到属性必须用 p3/serviceValidate（或 serviceValidate）。"
                                + "校验是服务端到服务端的调用，不要把票据校验放在浏览器里做"),
                new Step("配置登出",
                        "CAS 登出地址见上表。需要签名断言的场景请改用 SAML 2.0：CAS 协议本身不提供"));
    }

    private static List<Step> jwtSteps() {
        return List.of(
                new Step("从浏览器调用本应用的令牌端点",
                        "地址见上表。它用当前登录会话认证，因此只能在用户已登录的浏览器里调用，"
                                + "没有 client_id / client_secret，也不能用 client_credentials"),
                new Step("应用侧用 jwks 验签",
                        "按 kid 选 key，校验 iss / aud / exp。签名密钥会轮换，不要硬编码公钥"),
                new Step("按 sub 索引应用自己的本地账号",
                        "sub 取什么由应用配置的「sub 来源」决定（数字主键 / 用户名 / 邮箱）。"
                                + "两侧必须用同一个口径，否则同一个人会在应用里被当成两个账号"),
                new Step("把 TTL 配短",
                        "这条通道刻意没有吊销机制：令牌签出去就只能等它过期。"
                                + "因此它适合「换一次票、立刻用掉」的场景，不适合当长期凭据"),
                new Step("不要拿它调开放 API",
                        "这张令牌不是 access_token、没有 scope 声明，开放 API 会拒绝它。"
                                + "机器对机器请另建一个 API 协议的应用"));
    }

    private static List<Step> proxySteps() {
        return List.of(
                new Step("在「反向代理路由」里为本应用建路由",
                        "填 host 与路径前缀，绑定到本应用。判定是 fail-closed 的：没有路由命中就 403，"
                                + "所以「什么都没配」不等于「全部放行」"),
                new Step("把网关的认证子请求指向 verify 端点",
                        "地址见上表。Nginx 用 auth_request，Traefik 用 forwardAuth；"
                                + "网关要把原始请求的 host 与 path 透传过来，判定靠它们命中路由"),
                new Step("配置要透传给后端的身份头",
                        "在路由的 header_mappings 里配。后端应用从这些头里读身份，"
                                + "因此后端必须只信任来自网关的请求，不能接受客户端自带的同名头"),
                new Step("用路由页的「试算」验证",
                        "试算复用与 verify 完全相同的判定代码，能在不改网关的情况下确认"
                                + "某个 host + path 会命中哪条规则、得到什么结论"),
                new Step("oauth2-proxy 兼容模式另有三个端点",
                        "路由模式选 OAUTH2_PROXY 时，网关指向 auth / start / callback 三个地址（见上表），"
                                + "而不是 verify"));
    }
}