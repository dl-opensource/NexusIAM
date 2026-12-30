package com.nexusiam.app.oidc;

import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.service.UserAttributeService;
import com.nexusiam.meta.BaseUserFields;
import com.nexusiam.meta.IamFieldOption;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * OIDC 令牌声明词表：默认下发哪些、可按应用追加哪些、追加的从哪儿取值。
 * 控制台下拉框、{@code OidcClientRegistrar} 的保存期校验与签发取值共用这一份，
 * 保证「界面上能选」与「签发时会下发」一致。
 *
 * <p><b>只增不减</b>：{@link #defaultClaims()} 不由 {@code jwt_config} 决定 —— 九个
 * （{@code sub}、租户、角色、组、组织、委派）恒在令牌里，另六个（{@code preferred_username} /
 * {@code name} / {@code picture} / {@code locale} / {@code email} / {@code phone_number}）
 * 取决于客户端取得的 scope，管理员只能追加。不提供「精简令牌」开关：收窄手段是应用请求的 scope，
 * 去掉 {@code sub} / {@code tenant_id} 会让接入方账号关联静默失效。</p>
 */
@Component
public class OidcClaimCatalog {

    /**
     * 一条可选声明。
     *
     * @param claim     JWT 里的声明名，也就是存进 {@code jwt_config} 的字面量
     * @param label     中文显示名
     * @param group     控制台分组名
     * @param source    值的来源说明，供管理员判断放行了什么
     * @param scope     必须授予该 scope 才下发；null 表示不受 scope 约束
     * @param standard  是否 OIDC Core 定义的标准声明
     * @param tokenType 只在这一种令牌上可配，取 {@link #TOKEN_TYPE_ID_TOKEN} 或
     *                  {@link #TOKEN_TYPE_ACCESS_TOKEN}；null 表示两种令牌都可配
     */
    public record OidcClaimOption(String claim, String label, String group,
                                  String source, String scope, boolean standard, String tokenType) {

        /** 该声明能不能配在 {@code tokenType} 这一种令牌上。 */
        public boolean appliesTo(String tokenType) {
            return this.tokenType == null || this.tokenType.equals(tokenType);
        }
    }

    /**
     * 默认声明的分组名。这批声明不由 {@code jwt_config} 配置，所以也不能出现在可追加清单里，
     * 分组只是内部标识：{@code OidcClaimCatalogVO} 把它们摊平成一份没有 group 字段的清单。
     *
     * <p>不叫「恒定发送」是因为其中六个（{@code preferred_username} / {@code name} / {@code picture} /
     * {@code locale} / {@code email} / {@code phone_number}）受 scope 约束，
     * 只请求 {@code openid} 的客户端拿不到它们，条件写在各自的 {@code scope} 上。</p>
     */
    public static final String GROUP_DEFAULT = "默认发送";
    public static final String GROUP_STANDARD = "OIDC 标准声明";
    public static final String GROUP_IAM = "IAM 自有声明";
    public static final String GROUP_CUSTOM = "自定义属性";

    public static final String SCOPE_PROFILE = "profile";
    public static final String SCOPE_EMAIL = "email";
    public static final String SCOPE_PHONE = "phone";

    /**
     * 放行「本应用命名空间下的权限码」的 scope，非 OIDC Core 定义。
     * 权限码属于授权数据而非身份资料，并入 profile 一族会让只请求姓名的客户端拿到整份权限清单。
     */
    public static final String SCOPE_PERMISSIONS = "permissions";

    /**
     * 令牌类型字面量，与 SAS 的 {@code OAuth2TokenType.getValue()} 一致。
     *
     * <p>{@code TokenClaimService} 的同名常量直接引用这两个。不反向引用它，
     * 否则会形成 {@code app → auth} 的包依赖，而它已经依赖本类。</p>
     */
    public static final String TOKEN_TYPE_ID_TOKEN = "id_token";
    public static final String TOKEN_TYPE_ACCESS_TOKEN = "access_token";

    /**
     * access_token 上的权限码声明名。值不由本词表产出，见 {@link #ISSUER_RESOLVED}。
     */
    public static final String CLAIM_PERMISSIONS = "permissions";

    /**
     * JWT 直发令牌的类型标记声明。
     *
     * <p>id_token 与访问令牌同源、同 {@code aud}，唯一稳定的区别是 {@code scope}。
     * JWT 直发不携带授权范围，因此没有 scope，必须自带类型标记，
     * 否则接入方无法区分 {@code aud} 为应用编码的 JWT 属于哪一类。</p>
     *
     * <p>登记进 {@link #PROTOCOL_CLAIMS}，使按应用追加的声明无法覆盖它：
     * 名为 {@code nxi_token_type} 的租户自定义属性不得把直发令牌伪装成 id_token。</p>
     */
    public static final String CLAIM_NXI_TOKEN_TYPE = "nxi_token_type";

    /** {@link #CLAIM_NXI_TOKEN_TYPE} 的取值：由 JWT 直发端点签发。 */
    public static final String TOKEN_TYPE_JWT_DIRECT = "JWT_DIRECT";

    /**
     * 协议保留声明名。追加声明与其中任何一个同名时，会覆盖授权服务器计算出的值：
     * {@code exp} 被覆盖会签发不过期的令牌，{@code sub} 被覆盖会把令牌归属到其他主体。
     */
    public static final Set<String> PROTOCOL_CLAIMS = Set.of(
            "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope", "client_id",
            "nonce", "auth_time", "azp", "at_hash", "c_hash", "sid", CLAIM_NXI_TOKEN_TYPE);

    /** 租户自定义属性的 field_key 约束，与 UserAttrSchemaSaveRequest 上的 @Pattern 一致 */
    private static final Pattern CLAIM_NAME = Pattern.compile("^[a-z][a-z0-9_]{0,63}$");

    /**
     * 默认下发、不接受按应用配置的声明，顺序就是它们在 id_token / access_token 里出现的顺序。
     *
     * <p>必须与 {@code SecurityConfig.tokenCustomizer} 和 {@code UserPrincipal.toClaims()} 的实际产出一致。
     * {@code email_verified} / {@code phone_number_verified} 虽挂在 {@code SecurityConfig.EMAIL_CLAIMS} /
     * {@code PHONE_CLAIMS} 上、{@code /userinfo} 也按 scope 放行，但 {@code toClaims()} 从不产出这两个键，
     * 主体上也无对应字段（核验标记只存在 {@code nxi_user} 行里），故归入可追加声明。</p>
     *
     * <p>前六个由 {@code nxi_user} 列派生（{@code preferred_username} / {@code name} / {@code email} /
     * {@code phone_number} / {@code picture} / {@code locale}），经 {@code SecurityConfig.releasesStandard}
     * 按 scope 放行，id_token、access_token 与 {@code /userinfo} 共用同一判定，故标注各自 scope；
     * 其余九个由 {@code tokenCustomizer} 显式注入，scope 为 null。对应关系由
     * {@code SecurityConfigClaimScopesTest} 逐项核对。</p>
     *
     * <p>{@code TokenClaimService.guarded()} 挡掉追加声明中的同名键，故 {@code tokenCustomizer} 的放行
     * 是这六个进入任何令牌的<b>唯一</b>通道；挪到可追加侧会让它在三种出口上一起消失。</p>
     */
    private static final Map<String, OidcClaimOption> DEFAULTS = defaults();

    /** 可追加的内置声明：OIDC 标准声明在前，IAM 自有声明在后。 */
    private static final List<SourcedClaim> BUILT_IN = builtIn();

    private static final Map<String, SourcedClaim> BY_CLAIM = byClaim();

    /**
     * 词表只登记名字、值由签发器在签发那一刻自己取的声明。
     *
     * <p>{@code permissions} 需按应用命名空间实时展开权限码的数据库查询，而本词表取值函数签名是
     * {@code (UserEntity, UserPrincipal) -> Object}，无法查询；
     * {@code UserPrincipal.getPermissionCodes()} 又是登录时刻快照，不满足「每次发放或刷新时取最新」。
     * 取值落在 {@code TokenClaimService}。</p>
     *
     * <p>刻意<b>不进</b> {@link #BY_CLAIM}：{@link #resolve} 认不出的名字被 {@link #TAKEN} 挡掉，
     * 故既不读 {@code nxi_user}，也不会被同名租户属性顶替。但仍须登记在词表里 ——
     * 控制台下拉框与 {@code OidcClientRegistrar} 的保存期校验都读它，
     * 不登记会造成签发时下发、界面选不到、保存被拒。</p>
     */
    private static final List<OidcClaimOption> ISSUER_RESOLVED = List.of(
            new OidcClaimOption(CLAIM_PERMISSIONS, "应用权限码", GROUP_IAM,
                    "签发时按本应用的命名空间实时展开主体权限码（app_id 隔离，不走缓存）",
                    SCOPE_PERMISSIONS, false, TOKEN_TYPE_ACCESS_TOKEN));

    /** 已经被占用的声明名：保留名 + 默认名 + 内置可选名，自定义属性不得与之同名 */
    private static final Set<String> TAKEN = taken();

    private final UserAttributeService attributeService;

    public OidcClaimCatalog(UserAttributeService attributeService) {
        this.attributeService = attributeService;
    }

    /** 默认下发的声明名，也就是「不能按应用取消」的那一批。 */
    public static List<String> defaultClaims() {
        return List.copyOf(DEFAULTS.keySet());
    }

    public static boolean isDefaultClaim(String claim) {
        return claim != null && DEFAULTS.containsKey(claim.trim());
    }

    /**
     * 默认下发的声明连同中文名、来源与 scope 条件，控制台按只读渲染。
     *
     * <p>只读静态的 {@code DEFAULTS}，所以是静态方法：签发路径上的 {@code SecurityConfig} 与
     * 词表测试都要按这份清单核对 scope 标注，不该为了拿它先注入一个 bean。</p>
     */
    public static List<OidcClaimOption> defaultOptions() {
        return List.copyOf(DEFAULTS.values());
    }

    /**
     * 该租户的管理员可以追加的声明。
     *
     * @param tenantId 租户；为 null（平台级调用）时只返回内置声明 —— 自定义属性是租户私有的，
     *                 没有租户上下文就无从查起
     */
    public List<OidcClaimOption> selectable(Long tenantId) {
        List<OidcClaimOption> options = new ArrayList<>(BUILT_IN.size() + ISSUER_RESOLVED.size());
        for (SourcedClaim claim : BUILT_IN) {
            options.add(claim.option());
        }
        options.addAll(ISSUER_RESOLVED);
        options.addAll(customAttributes(tenantId));
        return Collections.unmodifiableList(options);
    }

    /**
     * 值不由本词表产出、而由签发器在签发那一刻取的声明名。
     *
     * <p>{@link #resolve} 对这批名字一律不产出值。签发路径据此知道自己必须补上取值，
     * 词表测试据此知道「可追加的内置声明都取得到值」这条断言该跳过谁。</p>
     */
    public static Set<String> issuerResolvedClaims() {
        Set<String> names = new LinkedHashSet<>(ISSUER_RESOLVED.size());
        for (OidcClaimOption option : ISSUER_RESOLVED) {
            names.add(option.claim());
        }
        return Collections.unmodifiableSet(names);
    }

    /** 可追加声明名的集合，保存应用时按它校验。 */
    public Set<String> selectableNames(Long tenantId) {
        Set<String> names = new LinkedHashSet<>();
        for (OidcClaimOption option : selectable(tenantId)) {
            names.add(option.claim());
        }
        return names;
    }

    /**
     * 取一批声明的值。null 与空串跳过，返回的 map 保持入参顺序。
     *
     * <p>内置声明读 {@code nxi_user} 行，自定义属性读该行 {@code attributes} JSON。认不出的名字按
     * 自定义属性处理，再由租户属性定义过滤：定义里没有的键不产出值，已删除的属性因此静默失效。
     * {@link #issuerResolvedClaims()} 在 {@link #TAKEN} 里，本方法不产出值，由签发器自行取值。</p>
     */
    public Map<String, Object> resolve(Collection<String> claims, UserEntity user,
                                       UserPrincipal principal, Long tenantId) {
        Map<String, Object> resolved = new LinkedHashMap<>();
        if (claims == null || claims.isEmpty() || user == null) {
            return resolved;
        }
        List<String> attributeNames = new ArrayList<>();
        for (String raw : claims) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String name = raw.trim();
            SourcedClaim claim = BY_CLAIM.get(name);
            if (claim == null) {
                if (TAKEN.contains(name)) {
                    // 协议声明、默认声明与签发器取值的声明都不接受属性 JSON 的值。
                    // resolve 是公开方法，同名属性可由此覆盖 sub / exp / permissions
                    continue;
                }
                attributeNames.add(name);
                continue;
            }
            put(resolved, name, claim.read().apply(user, principal));
        }
        if (!attributeNames.isEmpty()) {
            resolveAttributes(resolved, attributeNames, user, tenantId);
        }
        return resolved;
    }

    private void resolveAttributes(Map<String, Object> resolved, List<String> names,
                                   UserEntity user, Long tenantId) {
        Map<String, Object> attributes = JsonUtils.toMap(user.getAttributes());
        if (attributes.isEmpty()) {
            return;
        }
        // 只认本租户仍生效的属性定义：masked=1 的字段在控制台已脱敏，进令牌等于绕过脱敏；
        // 已停用的定义说明租户已收回该字段
        Map<String, Boolean> defined = new LinkedHashMap<>();
        for (UserAttrSchemaEntity schema : attributeService.activeSchemas(tenantId)) {
            defined.put(schema.getFieldKey(), Integer.valueOf(1).equals(schema.getMasked()));
        }
        for (String name : names) {
            Boolean masked = defined.get(name);
            if (masked == null || masked) {
                continue;
            }
            put(resolved, name, attributes.get(name));
        }
    }

    private static void put(Map<String, Object> resolved, String name, Object value) {
        if (value == null || (value instanceof CharSequence text && text.toString().isBlank())) {
            // 空值不进令牌：接入方无法区分「声明缺失」与「声明为空串」，
            // 空键会被当成真实资料存下来
            return;
        }
        resolved.put(name, jwtValue(value));
    }

    /**
     * 把值转成 JWT 里合法的形状。
     *
     * <p>{@code LocalDate} 不是 JSON 类型，交给 Nimbus 序列化器的结果取决于版本，
     * 而 OIDC Core 要求 {@code birthdate} 这类声明是 {@code YYYY-MM-DD} 字符串，
     * 故就地转成字符串，不依赖序列化器的兜底行为。其余值均为 JSON 原生类型，原样放行。</p>
     */
    private static Object jwtValue(Object value) {
        return value instanceof LocalDate date ? date.toString() : value;
    }

    private List<OidcClaimOption> customAttributes(Long tenantId) {
        if (tenantId == null) {
            return List.of();
        }
        List<OidcClaimOption> options = new ArrayList<>();
        for (UserAttrSchemaEntity schema : attributeService.activeSchemas(tenantId)) {
            String key = schema.getFieldKey();
            if (key == null || !CLAIM_NAME.matcher(key).matches()) {
                // field_key 保存时由 @Pattern 校验，但库里可能存在直连 SQL 或种子写入的行。
                // 这类键作声明名会使整个 JWT 在严格的客户端库中解析失败，因此少下发一个属性
                continue;
            }
            if (TAKEN.contains(key)) {
                // 同名属性必须排除在词表外：声明按名字合并，名为 sub / tenant_id / real_name
                // 的属性会静默覆盖协议声明或内置声明
                continue;
            }
            if (Integer.valueOf(1).equals(schema.getMasked())) {
                // masked 属性在控制台与用户资料页均已脱敏，令牌是唯一还能拿到原值的出口，
                // 放行等于向每个接入方下发明文证件号 / 银行卡号
                continue;
            }
            String label = schema.getFieldLabel() == null || schema.getFieldLabel().isBlank()
                    ? key : schema.getFieldLabel();
            options.add(new OidcClaimOption(key, label, GROUP_CUSTOM,
                    "租户自定义属性 " + key, null, false, null));
        }
        return options;
    }

    /**
     * 一条能真正取到值的内置声明。
     *
     * <p>取值函数与词表写在一起，避免「下拉框里有、令牌里没有」：新增声明必须说清从哪一列读。</p>
     *
     * <p>刻意未收录的 OIDC 标准声明：{@code given_name} / {@code family_name} / {@code middle_name}
     * —— {@code nxi_user} 只有整块 {@code real_name}，按空格或首字切分对英文名与中文名都不成立；
     * {@code website} / {@code profile} / {@code address} —— 无对应列；{@code updated_at} ——
     * {@link BaseUserFields#exclusions()} 判给审计元数据，不进任何词表。</p>
     *
     * <p>{@link BaseUserFields#exclusions()} 其余各列同样不收录：{@code passwordChangedAt} /
     * {@code passwordExpiredAt} / {@code mustChangePassword} 暴露改密窗口；{@code failedLoginCount} /
     * {@code lockedUntil} 是攻击探测指标，给撞库方实时反馈；{@code lastLoginAt} / {@code lastLoginIp}
     * 属网络遥测，可用于定位与绕过风控；{@code mfaEnabled} / {@code mfaEnrolledFactors} 暴露安全姿态、
     * 标出无第二因素的账号；{@code isPlatformAdmin} 标出高价值目标；{@code idSourceId} / {@code extra}
     * 是内部记账；{@code createdBy} / {@code updatedBy} 把操作人账号名带进令牌，形成二次泄露。</p>
     *
     * <p>例外是 {@code email_verified} 与 {@code phone_number_verified}：两列虽在排除清单里，
     * 但清单写明「只作为 OIDC 标准声明按需下发」，排除的是当作普通资料字段挑选，不是这个用途。</p>
     */
    private record SourcedClaim(String claim, String label, String source, String scope,
                                boolean standard, BiFunction<UserEntity, UserPrincipal, Object> read) {

        OidcClaimOption option() {
            // tokenType 恒为 null：这批值来自 nxi_user 列或会话主体字段，两种令牌都取得到。
            // 只限一种令牌的是 ISSUER_RESOLVED，它们需要在签发时另做查询。
            return new OidcClaimOption(claim, label, standard ? GROUP_STANDARD : GROUP_IAM,
                    source, scope, standard, null);
        }
    }

    private static List<SourcedClaim> builtIn() {
        List<SourcedClaim> claims = new ArrayList<>();
        // OIDC Core 标准声明按各自 scope 释放，缺 scope 不下发，
        // 与 SecurityConfig.mapUserInfo 对 /userinfo 的做法一致
        claims.add(ofField("nickname", SCOPE_PROFILE, true, UserEntity::getNickname));
        claims.add(ofField("gender", SCOPE_PROFILE, true, UserEntity::getGender));
        claims.add(ofField("birthDate", SCOPE_PROFILE, true, UserEntity::getBirthDate));
        claims.add(ofField("timezone", SCOPE_PROFILE, true, UserEntity::getTimezone));
        claims.add(new SourcedClaim("email_verified", "邮箱已核验",
                "nxi_user.email_verified（验证码流程写入的信任标记）",
                SCOPE_EMAIL, true, (user, principal) -> verified(user.getEmailVerified())));
        claims.add(new SourcedClaim("phone_number_verified", "手机号已核验",
                "nxi_user.mobile_verified（验证码流程写入的信任标记）",
                SCOPE_PHONE, true, (user, principal) -> verified(user.getMobileVerified())));
        // IAM 自有声明不受三个标准 scope 约束：scope 词表里没有对应项，
        // 套用 profile 只会让管理员多配一步
        claims.add(ofField("realName", null, false, UserEntity::getRealName));
        claims.add(ofField("employeeNo", null, false, UserEntity::getEmployeeNo));
        claims.add(ofField("jobTitle", null, false, UserEntity::getJobTitle));
        claims.add(ofField("hireDate", null, false, UserEntity::getHireDate));
        claims.add(ofField("leaveDate", null, false, UserEntity::getLeaveDate));
        claims.add(ofField("mobileCountryCode", null, false, UserEntity::getMobileCountryCode));
        claims.add(ofField("primaryOrgId", null, false, UserEntity::getPrimaryOrgId));
        claims.add(new SourcedClaim("primary_org_name", "主组织名称",
                "会话主体（登录时按 nxi_user.primary_org_id 解析出的组织名）",
                null, false, (user, principal) -> principal == null ? null : principal.getPrimaryOrgName()));
        claims.add(ofField("externalId", null, false, UserEntity::getExternalId));
        claims.add(ofField("status", null, false, UserEntity::getStatus));
        claims.add(ofField("userType", null, false, UserEntity::getUserType));
        claims.add(ofField("remark", null, false, UserEntity::getRemark));
        return Collections.unmodifiableList(claims);
    }

    /**
     * 由 {@link BaseUserFields} 的字段派生一条声明：中文名与声明名取自那份冻结契约，
     * 这里只补取值方式。字段名不在契约里则启动失败，避免控制台下拉框出现空白行。
     */
    private static SourcedClaim ofField(String field, String scope, boolean standard,
                                        Function<UserEntity, Object> read) {
        IamFieldOption option = BaseUserFields.find(field);
        String claim = BaseUserFields.claimOf(field);
        if (option == null || claim == null) {
            throw new IllegalStateException("BaseUserFields 里没有字段 " + field + " 或它没有声明名，"
                    + "无法登记为可选的令牌声明");
        }
        return new SourcedClaim(claim, option.label(), "nxi_user." + column(field), scope, standard,
                (user, principal) -> read.apply(user));
    }

    private static Boolean verified(Integer flag) {
        return Integer.valueOf(1).equals(flag);
    }

    private static Map<String, SourcedClaim> byClaim() {
        Map<String, SourcedClaim> map = new LinkedHashMap<>();
        for (SourcedClaim claim : BUILT_IN) {
            SourcedClaim previous = map.put(claim.claim(), claim);
            if (previous != null) {
                throw new IllegalStateException("令牌声明名重复: " + claim.claim());
            }
        }
        return Collections.unmodifiableMap(map);
    }

    private static Set<String> taken() {
        Set<String> taken = new LinkedHashSet<>(PROTOCOL_CLAIMS);
        taken.addAll(DEFAULTS.keySet());
        for (SourcedClaim claim : BUILT_IN) {
            taken.add(claim.claim());
        }
        for (OidcClaimOption option : ISSUER_RESOLVED) {
            // 同名即两条声明争用同一个 JWT 键，而 resolve 只认 BY_CLAIM 里的那一份，
            // 覆盖结果取决于调用顺序。启动期失败优于运行期静默错误。
            if (!taken.add(option.claim())) {
                throw new IllegalStateException("令牌声明名重复: " + option.claim());
            }
        }
        return Collections.unmodifiableSet(taken);
    }

    private static Map<String, OidcClaimOption> defaults() {
        Map<String, OidcClaimOption> map = new LinkedHashMap<>();
        // sub 与 uuid 之外这六条来自 nxi_user 列，中文名与声明名沿用字段契约，
        // 由 SecurityConfig.releasesStandard 按 scope 放行；这里的 scope 必须与
        // SecurityConfig 的 PROFILE_CLAIMS / EMAIL_CLAIMS / PHONE_CLAIMS 三张表一致
        putDefault(map, "sub", "用户主体标识", "会话主体，取值由该应用的「sub 来源」配置决定："
                + "数据库主键（默认）/ 用户 UUID / 邮箱", true);
        putDefault(map, "uuid", "用户 UUID", "nxi_user.uuid，系统生成的对外主体标识，不随改名变化", false);
        putDefaultOfField(map, "username", null, true, SCOPE_PROFILE);
        putDefaultOfField(map, "displayName", "nxi_user.display_name，为空时退回登录名", true, SCOPE_PROFILE);
        putDefaultOfField(map, "email", null, true, SCOPE_EMAIL);
        putDefaultOfField(map, "mobile", null, true, SCOPE_PHONE);
        putDefaultOfField(map, "avatar", "nxi_user.avatar；相对地址（/api/v1/assets/raw/…）"
                        + "在签发时按 issuer 补成完整可访问的绝对地址，本身已是绝对地址的（如上游身份源头像）原样下发",
                true, SCOPE_PROFILE);
        putDefaultOfField(map, "locale", null, true, SCOPE_PROFILE);
        putDefault(map, "tenant_id", "租户 ID", "会话主体", false);
        putDefault(map, "tenant_code", "租户编码", "会话主体", false);
        putDefault(map, "principal_type", "主体类型", "会话主体（USER / SERVICE_ACCOUNT / AGENT）", false);
        putDefault(map, "roles", "角色编码",
                "签发时按本应用的命名空间实时展开主体角色（app_id 隔离，不走缓存）", false);
        putDefault(map, "groups", "用户组编码", "会话主体的用户组列表", false);
        putDefault(map, "org_ids", "组织 ID", "会话主体的组织归属", false);
        putDefault(map, "act", "代理行动声明", "委派场景下的被代理用户（RFC 8693）", false);
        putDefault(map, "delegation_id", "委派标识", "会话主体的权限委派记录", false);
        return Collections.unmodifiableMap(map);
    }

    /** 不受 scope 约束的那一批：{@code tokenCustomizer} 直接 {@code claims.claim(...)}，拿到令牌就一定在里面。 */
    private static void putDefault(Map<String, OidcClaimOption> map, String claim, String label,
                                   String source, boolean standard) {
        // tokenType 传 null：默认声明本来就不接受按应用配置，「能配在哪种令牌上」对它没有意义
        map.put(claim, new OidcClaimOption(claim, label, GROUP_DEFAULT, source, null, standard, null));
    }

    /** source 传 null 时按 {@code nxi_user.<列名>} 生成，只有需要额外说明的字段才手写。 */
    private static void putDefaultOfField(Map<String, OidcClaimOption> map, String field,
                                          String source, boolean standard, String scope) {
        OidcClaimOption option = defaultOf(field, source, standard, scope);
        map.put(option.claim(), option);
    }

    private static OidcClaimOption defaultOf(String field, String source, boolean standard, String scope) {
        IamFieldOption option = BaseUserFields.find(field);
        String claim = BaseUserFields.claimOf(field);
        if (option == null || claim == null) {
            throw new IllegalStateException("BaseUserFields 里没有字段 " + field + " 或它没有声明名，"
                    + "无法登记为默认下发的令牌声明");
        }
        return new OidcClaimOption(claim, option.label(), GROUP_DEFAULT,
                source == null ? "nxi_user." + column(field) : source, scope, standard, null);
    }

    /** camelCase 字段名转 {@code nxi_user} 的下划线列名，只为拼「值从哪来」这句说明。 */
    private static String column(String field) {
        StringBuilder builder = new StringBuilder(field.length() + 4);
        for (char c : field.toCharArray()) {
            if (Character.isUpperCase(c)) {
                builder.append('_').append(Character.toLowerCase(c));
            } else {
                builder.append(c);
            }
        }
        return builder.toString();
    }
}
