package com.nexusiam.bootstrap;

import com.nexusiam.authz.support.PermissionDefinition;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 平台内置权限点与角色目录。
 * 权限编码统一为 {@code 资源:动作}，与前端菜单、策略引擎的 subject.permissions 变量保持一致。
 */
public final class BuiltInCatalog {

    private BuiltInCatalog() {
    }

    /** 资源前缀 → {中文名, 资源类型}。 */
    private static final Map<String, String[]> MODULES = new LinkedHashMap<>();

    static {
        MODULES.put("tenant", new String[]{"租户管理", "TENANT"});
        MODULES.put("federation", new String[]{"租户联邦", "FEDERATION"});
        MODULES.put("org", new String[]{"组织管理", "ORG"});
        MODULES.put("user", new String[]{"用户管理", "USER"});
        MODULES.put("group", new String[]{"用户组管理", "GROUP"});
        MODULES.put("attr", new String[]{"自定义属性", "USER_ATTR"});
        MODULES.put("invitation", new String[]{"注册邀请码", "INVITATION"});
        MODULES.put("idsource", new String[]{"身份源管理", "ID_SOURCE"});
        MODULES.put("sync", new String[]{"同步任务", "SYNC_JOB"});
        MODULES.put("upstream", new String[]{"上游身份源", "UPSTREAM_IDP"});
        MODULES.put("app", new String[]{"应用管理", "APP"});
        MODULES.put("openapi", new String[]{"开放 API", "OPEN_API"});
        MODULES.put("key", new String[]{"签名密钥", "SIGNING_KEY"});
        MODULES.put("sso", new String[]{"SSO 协议配置", "SSO_PROTOCOL"});
        MODULES.put("oidc-token", new String[]{"OIDC 令牌", "OIDC_TOKEN"});
        MODULES.put("role", new String[]{"角色管理", "ROLE"});
        MODULES.put("permission", new String[]{"权限点管理", "PERMISSION"});
        MODULES.put("policy", new String[]{"策略管理", "POLICY"});
        MODULES.put("authz", new String[]{"授权决策", "AUTHZ"});
        MODULES.put("temp-perm", new String[]{"临时权限", "TEMP_PERMISSION"});
        MODULES.put("approval", new String[]{"审批流", "APPROVAL"});
        MODULES.put("review", new String[]{"访问审查", "ACCESS_REVIEW"});
        MODULES.put("session", new String[]{"会话管理", "SESSION"});
        MODULES.put("device", new String[]{"设备管理", "DEVICE"});
        MODULES.put("mfa", new String[]{"MFA 管理", "MFA"});
        MODULES.put("risk", new String[]{"风险管理", "RISK"});
        MODULES.put("audit", new String[]{"审计日志", "AUDIT"});
        MODULES.put("ueba", new String[]{"行为分析", "UEBA"});
        MODULES.put("alert", new String[]{"告警管理", "ALERT"});
        MODULES.put("service-account", new String[]{"服务账号", "SERVICE_ACCOUNT"});
        MODULES.put("api-key", new String[]{"API 密钥", "API_KEY"});
        MODULES.put("agent", new String[]{"AI Agent 身份", "AGENT"});
        MODULES.put("delegation", new String[]{"权限委派", "DELEGATION"});
        MODULES.put("brand", new String[]{"品牌配置", "BRAND"});
        MODULES.put("login-page", new String[]{"登录页配置", "LOGIN_PAGE"});
        MODULES.put("custom-domain", new String[]{"自定义域名", "CUSTOM_DOMAIN"});
        MODULES.put("template", new String[]{"消息模板", "MSG_TEMPLATE"});
        MODULES.put("mail", new String[]{"邮件配置", "MAIL_CONFIG"});
        MODULES.put("sms", new String[]{"短信配置", "SMS_CONFIG"});
        MODULES.put("notify", new String[]{"通知发送", "NOTIFICATION"});
        MODULES.put("asset", new String[]{"文件资产", "FILE_ASSET"});
        MODULES.put("storage", new String[]{"对象存储", "STORAGE"});
        MODULES.put("webhook", new String[]{"Webhook", "WEBHOOK"});
        MODULES.put("system", new String[]{"系统配置", "SYSTEM_CONFIG"});
        MODULES.put("i18n", new String[]{"国际化词条", "I18N"});
    }

    /** 资源前缀 → 除 read/write/delete 之外的额外动作。 */
    private static final Map<String, List<String>> EXTRA_ACTIONS = new LinkedHashMap<>();

    static {
        EXTRA_ACTIONS.put("idsource", List.of("test"));
        EXTRA_ACTIONS.put("upstream", List.of("test"));
        EXTRA_ACTIONS.put("sync", List.of("run", "cancel"));
        EXTRA_ACTIONS.put("key", List.of("rotate"));
        EXTRA_ACTIONS.put("role", List.of("create", "update", "bind", "grant", "revoke"));
        EXTRA_ACTIONS.put("permission", List.of("create", "update"));
        EXTRA_ACTIONS.put("app", List.of("grant", "revoke"));
        EXTRA_ACTIONS.put("approval", List.of("approve"));
        // export 单列，不归入 review:read：报告抽屉只展示进度与统计，导出取得的是全租户权限持有
        // 名单，合并授予会使只读合规岗获得可导出的权限矩阵；复用 review:write 则会混淆修改活动与导出。
        // 与 audit:export 同一决策。
        EXTRA_ACTIONS.put("review", List.of("run", "export"));
        EXTRA_ACTIONS.put("authz", List.of("decide", "simulate"));
        EXTRA_ACTIONS.put("policy", List.of("publish", "rollback"));
        EXTRA_ACTIONS.put("api-key", List.of("rotate"));
        EXTRA_ACTIONS.put("agent", List.of("invoke", "suspend"));
        EXTRA_ACTIONS.put("delegation", List.of("grant", "revoke"));
        EXTRA_ACTIONS.put("session", List.of("revoke"));
        // revoke 是处置动作而非删除资源：台账行须保留用于审计与链路追踪，删除即销毁证据，
        // 与 session:revoke 同理，因此不复用 delete。
        // reveal 同样必须单列，不能复用 read：台账中只有 SHA-256，明文取自 oauth2_authorization，
        // 取得仍然有效的 Bearer 令牌即可以该用户身份访问下游应用。归入 oidc-token:read 会使全局只读的
        // 审计员一并获得该能力，破坏审计员角色的只读边界。
        EXTRA_ACTIONS.put("oidc-token", List.of("revoke", "reveal"));
        EXTRA_ACTIONS.put("mfa", List.of("reset"));
        EXTRA_ACTIONS.put("user", List.of("reset-password", "import", "export"));
        EXTRA_ACTIONS.put("audit", List.of("export", "verify"));
        EXTRA_ACTIONS.put("storage", List.of("test"));
        EXTRA_ACTIONS.put("alert", List.of("acknowledge"));
        EXTRA_ACTIONS.put("template", List.of("send-test"));
        EXTRA_ACTIONS.put("login-page", List.of("publish"));
        EXTRA_ACTIONS.put("brand", List.of("publish"));
    }

    /**
     * 不派发自动 {@code write} 的模块。{@link #permissions()} 默认给每个模块派生
     * {@code read/write/delete}，但没有端点消费 {@code *:write} 的模块若也派发，权限点树上就会出现
     * 勾选后不授予任何能力的项。两类原因：
     * <ul>
     *   <li><b>写能力被更细的动词取代</b>：{@code role} / {@code permission} 的写端点按
     *       {@code create} / {@code update} 分别登记，移除 {@code write} 后粒度更细，可配出可修改角色
     *       描述但不能创建新角色的职责分离岗位。</li>
     *   <li><b>只增不改的流水台账</b>：同步任务、决策日志、OIDC 令牌台账、审计日志、发送记录都没有
     *       编辑历史的端点，处置各有专属动词（{@code sync:run} / {@code authz:decide} /
     *       {@code oidc-token:revoke} / {@code audit:verify} / {@code notify:read} 的收件人回显）。
     *       {@code delegation} 同理：委派授予后不可编辑，只能 {@code grant} / {@code revoke}。</li>
     * </ul>
     */
    private static final Set<String> NO_AUTO_WRITE = Set.of(
            "role", "permission", "sync", "authz", "oidc-token", "audit", "notify", "delegation");

    /**
     * 不派发自动 {@code delete} 的模块，理由与 {@link #NO_AUTO_WRITE} 同源：这些资源没有删除动作。
     * 流水台账（同步任务 / 决策日志 / 令牌台账 / 审计日志 / 发送记录 / 委派）删一行即销毁证据，
     * 处置一律走吊销或撤销，台账行留着做审计与链路追踪。单例配置（品牌 / 登录页 / 对象存储）每租户
     * 只有一行，改它是 {@code write} 或 {@code publish}，没有可删的对象。
     */
    private static final Set<String> NO_AUTO_DELETE = Set.of(
            "sync", "authz", "oidc-token", "audit", "notify", "delegation",
            "brand", "login-page", "storage");

    /** 生成全部内置权限点定义。 */
    public static List<PermissionDefinition> permissions() {
        List<PermissionDefinition> definitions = new ArrayList<>();
        MODULES.forEach((prefix, meta) -> {
            Set<String> actions = new LinkedHashSet<>(List.of("read", "write", "delete"));
            if (NO_AUTO_WRITE.contains(prefix)) {
                actions.remove("write");
            }
            if (NO_AUTO_DELETE.contains(prefix)) {
                actions.remove("delete");
            }
            actions.addAll(EXTRA_ACTIONS.getOrDefault(prefix, List.of()));
            actions.forEach(action -> definitions.add(new PermissionDefinition(
                    prefix + ":" + action,
                    meta[0] + "-" + actionLabel(action),
                    meta[1],
                    meta[1],
                    action,
                    "内置权限点",
                    true)));
        });
        return definitions;
    }

    private static String actionLabel(String action) {
        return switch (action) {
            case "read" -> "查看";
            case "write" -> "编辑";
            case "create" -> "新建";
            case "update" -> "编辑";
            case "delete" -> "删除";
            case "run" -> "执行";
            case "rotate" -> "轮换";
            case "approve" -> "审批";
            case "decide" -> "决策";
            case "simulate" -> "模拟";
            case "publish" -> "发布";
            case "rollback" -> "回滚";
            case "invoke" -> "调用";
            case "suspend" -> "停用";
            case "grant" -> "授予";
            case "revoke" -> "回收";
            case "reveal" -> "查看明文";
            case "reset" -> "重置";
            case "reset-password" -> "重置口令";
            case "import" -> "导入";
            case "export" -> "导出";
            case "verify" -> "校验";
            case "acknowledge" -> "确认";
            case "send-test" -> "测试发送";
            case "test" -> "连接测试";
            case "cancel" -> "取消";
            default -> action;
        };
    }

    /** 内置角色：编码 → {名称, 描述, 风险等级, 权限前缀集合}。`*` 表示全部权限。 */
    public record BuiltInRole(String code, String name, String description,
                              String riskLevel, Set<String> modulePrefixes) {
    }

    public static final BuiltInRole PLATFORM_ADMIN = new BuiltInRole(
            "PLATFORM_ADMIN", "平台超级管理员", "跨租户最高权限，仅在平台运维场景授予", "CRITICAL", Set.of("*"));

    public static final BuiltInRole TENANT_ADMIN = new BuiltInRole(
            "TENANT_ADMIN", "租户管理员", "本租户全部管理能力，不含平台级配置", "HIGH",
            allExcept("tenant", "system", "storage"));

    public static final BuiltInRole USER_ADMIN = new BuiltInRole(
            "USER_ADMIN", "身份管理员", "组织、用户、用户组、邀请码、身份源与同步", "MEDIUM",
            Set.of("org", "user", "group", "attr", "invitation", "idsource", "sync", "upstream", "federation"));

    public static final BuiltInRole APP_ADMIN = new BuiltInRole(
            "APP_ADMIN", "应用管理员", "应用接入、签名密钥、SSO 协议、OIDC 令牌与授权策略", "HIGH",
            Set.of("app", "key", "sso", "oidc-token", "policy", "authz", "role", "permission"));

    public static final BuiltInRole SECURITY_ADMIN = new BuiltInRole(
            "SECURITY_ADMIN", "安全管理员", "MFA、会话、设备、OIDC 令牌吊销、风险与告警处置", "HIGH",
            Set.of("mfa", "session", "device", "oidc-token", "risk", "alert", "ueba", "policy", "authz"));

    public static final BuiltInRole AUDITOR = new BuiltInRole(
            "AUDITOR", "审计员", "只读访问全部审计与治理数据", "LOW", Set.of());

    public static final BuiltInRole COMPLIANCE_OFFICER = new BuiltInRole(
            "COMPLIANCE_OFFICER", "合规官", "访问审查、审批处置与审计只读", "MEDIUM",
            Set.of("review", "approval", "audit"));

    public static final BuiltInRole HELPDESK = new BuiltInRole(
            "HELPDESK", "服务台", "用户查询、口令重置、会话与设备处置", "MEDIUM",
            Set.of("user", "session", "device", "mfa"));

    public static final BuiltInRole AGENT_OPERATOR = new BuiltInRole(
            "AGENT_OPERATOR", "Agent 运维", "非人类身份：服务账号、API 密钥、Agent 与权限委派", "HIGH",
            Set.of("service-account", "api-key", "agent", "delegation"));

    public static final BuiltInRole BRANDING_OPERATOR = new BuiltInRole(
            "BRANDING_OPERATOR", "品牌运营", "品牌、登录页、模板与素材", "MEDIUM",
            Set.of("brand", "login-page", "custom-domain", "template", "mail", "sms", "notify", "asset", "i18n"));

    public static List<BuiltInRole> roles() {
        return List.of(PLATFORM_ADMIN, TENANT_ADMIN, USER_ADMIN, APP_ADMIN, SECURITY_ADMIN,
                AUDITOR, COMPLIANCE_OFFICER, HELPDESK, AGENT_OPERATOR, BRANDING_OPERATOR);
    }

    /** 审计员为全局只读：所有模块的 read 权限。 */
    private static Set<String> auditorCodes() {
        Set<String> codes = new LinkedHashSet<>();
        MODULES.keySet().forEach(prefix -> codes.add(prefix + ":read"));
        codes.add("audit:export");
        codes.add("audit:verify");
        return codes;
    }

    /**
     * 不随模块前缀一起派发的权限码，以及例外持有者。{@link #permissionCodesOf} 按角色持有的模块前缀
     * 派生权限，但 {@code oidc-token:reveal} 会回显仍然有效的 Bearer 令牌明文，可以该用户身份访问任意
     * 下游应用，其敏感度不允许随前缀派发。{@code TENANT_ADMIN} 的前缀集合是 {@code allExcept(...)}、
     * {@code APP_ADMIN} 也含 {@code oidc-token}，按前缀派生都会取得该码，而这两个角色的职责都不需要读
     * 令牌明文；不排除会使为应用管理员增加模块这类日常操作静默扩大凭据外泄面。
     *
     * <p>{@code PLATFORM_ADMIN} 走 {@code "*"} 分支、不经前缀派生，本身即持有；{@code AUDITOR} 走
     * {@link #auditorCodes()} 只取 {@code :read}，不受影响。白名单只作用于按前缀派生的角色。
     * {@code PREFIX_EXEMPT_OWNERS} 仍列 {@code PLATFORM_ADMIN}：该项当前不生效，保留的目的是平台超管
     * 前缀由 {@code "*"} 改为显式清单时，不会移除唯一需要该能力的角色。</p>
     */
    private static final Set<String> PREFIX_EXEMPT_CODES = Set.of("oidc-token:reveal");

    private static final Set<String> PREFIX_EXEMPT_OWNERS = Set.of("PLATFORM_ADMIN", "SECURITY_ADMIN");

    public static Set<String> permissionCodesOf(BuiltInRole role) {
        if (role == AUDITOR) {
            return auditorCodes();
        }
        if (role.modulePrefixes().contains("*")) {
            Set<String> codes = new LinkedHashSet<>();
            permissions().forEach(definition -> codes.add(definition.code()));
            return codes;
        }
        Set<String> codes = new LinkedHashSet<>();
        permissions().stream()
                .filter(definition -> role.modulePrefixes().contains(prefixOf(definition.code())))
                .forEach(definition -> codes.add(definition.code()));
        if (!PREFIX_EXEMPT_OWNERS.contains(role.code())) {
            codes.removeAll(PREFIX_EXEMPT_CODES);
        }
        return codes;
    }

    private static String prefixOf(String code) {
        int idx = code.indexOf(':');
        return idx < 0 ? code : code.substring(0, idx);
    }

    private static Set<String> allExcept(String... excluded) {
        Set<String> prefixes = new LinkedHashSet<>(MODULES.keySet());
        List.of(excluded).forEach(prefixes::remove);
        return prefixes;
    }
}
