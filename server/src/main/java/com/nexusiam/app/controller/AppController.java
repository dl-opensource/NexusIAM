package com.nexusiam.app.controller;

import com.nexusiam.app.catalog.AppTemplateCatalog;
import com.nexusiam.app.dto.AppQuery;
import com.nexusiam.app.dto.AppSecretRotateRequest;
import com.nexusiam.app.dto.AppStatusRequest;
import com.nexusiam.app.dto.AppUpsertRequest;
import com.nexusiam.app.oidc.OidcClaimCatalog;
import com.nexusiam.app.service.AppOnboardingService;
import com.nexusiam.app.service.AppPortalService;
import com.nexusiam.app.service.AppService;
import com.nexusiam.app.service.JwtDirectTokenService;
import com.nexusiam.app.vo.AppDetailVO;
import com.nexusiam.app.vo.AppListVO;
import com.nexusiam.app.vo.AppOnboardingVO;
import com.nexusiam.app.vo.AppPortalItemVO;
import com.nexusiam.app.vo.AppSecretVO;
import com.nexusiam.app.vo.AppTemplateCatalogVO;
import com.nexusiam.app.vo.AppUsageVO;
import com.nexusiam.app.vo.JwtDirectTokenVO;
import com.nexusiam.app.vo.OidcClaimCatalogVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.CsvUtils;
import com.nexusiam.common.util.IpUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

@Tag(name = "应用管理", description = "应用注册、协议参数维护、启停、客户端密钥轮换")
@RestController
@RequestMapping("/api/v1/apps")
@RequiredArgsConstructor
public class AppController {

    private static final String PERMISSION = "app:write";
    // 删除不能复用 PERMISSION：过滤链对 DELETE /apps/{id} 按前缀推出 app:delete。
    // 两层要求不同的码即构成合取门禁：仅持有 app:write 的主体通过控制器校验后在过滤链被拒，
    // 仅持有 app:delete 的主体反之。控制台的删除按钮按 app:delete 收口，
    // 此处采用同一个码，两层判定一致。
    private static final String PERMISSION_DELETE = "app:delete";

    private static final byte[] UTF8_BOM = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF};
    private static final String[] USAGE_CSV_COLUMNS = {
            "appId", "code", "name", "clientId", "protocol", "windowDays", "from",
            "dimension", "key", "count"
    };

    private final AppService appService;
    private final OidcClaimCatalog claimCatalog;
    private final JwtDirectTokenService jwtDirectTokenService;
    private final AppPortalService appPortalService;
    private final AppOnboardingService appOnboardingService;

    @Operation(summary = "分页查询应用")
    @GetMapping
    public R<PageResult<AppListVO>> page(AppQuery query) {
        return R.ok(appService.page(query));
    }

    /**
     * 终端用户的应用门户：列出自己有权访问的业务系统。
     *
     * <p>刻意没有 {@code requirePermission}，{@code ApiAccessRules} 把它登记为自助放行，
     * 唯一权威在 {@link AppPortalService}：按归属租户取数 + 启用 + 门户可见 +
     * {@code AppAccessGuard} 逐个判定。返回的 VO 里没有 clientId、没有协议参数、没有授权名单，
     * 因此不需要 {@code app:read} —— 那是管理权限，发给每个员工等于交出全租户的应用配置。</p>
     */
    @Operation(summary = "我的应用门户：列出当前登录人有权访问、且管理员勾选了门户可见的启用应用")
    @GetMapping("/mine")
    public R<List<AppPortalItemVO>> mine(HttpServletRequest request) {
        return R.ok(appPortalService.mine(IpUtils.clientIp(request)));
    }

    /**
     * OIDC 令牌声明目录：默认发送的声明 + 可按应用追加的声明。
     *
     * <p>字面量路径不会被 {@code /{id}} 匹配：PathPattern 按具体度排序，字面量段优先于变量段，
     * {@code /api/v1/login-pages/default-register-fields} 适用同一条规则。
     * 若被 {@code /{id}} 匹配，{@code oidc-claims} 会被当作应用 ID 转换为 {@code Long}，
     * 前端收到 400 而非词表。</p>
     */
    @Operation(summary = "OIDC 令牌声明目录：默认发送的声明与可按应用追加的声明")
    @GetMapping("/oidc-claims")
    public R<OidcClaimCatalogVO> oidcClaims() {
        // 自定义属性是租户私有的，词表必须按当前管理员的租户取
        return R.ok(OidcClaimCatalogVO.of(OidcClaimCatalog.defaultOptions(),
                claimCatalog.selectable(SecurityUtils.currentTenantId())));
    }

    /**
     * 应用接入模板目录。挂在 {@code /apps} 前缀下而不是新开一个模块：
     * {@code ApiAccessRules} 对本前缀的 GET 按前缀回落推出 {@code app:read}，
     * 于是这个只读词表自动沿用早已播种并绑好角色的那个权限码。
     * 新开模块会派生出无调用方的 {@code write}/{@code delete}，即
     * {@code BuiltInCatalog.NO_AUTO_WRITE} 注释所述的无效配置项。
     *
     * <p>字面量路径不会被 {@code /{id}} 匹配，理由同 {@link #oidcClaims()}。</p>
     */
    @Operation(summary = "应用接入模板目录：接入形态预设与具名应用模板")
    @GetMapping("/templates")
    public R<AppTemplateCatalogVO> templates() {
        return R.ok(AppTemplateCatalogVO.of(AppTemplateCatalog.archetypes(), AppTemplateCatalog.templates()));
    }

    @Operation(summary = "查询应用详情（含协议参数与脱敏凭据指纹）")
    @GetMapping("/{id}")
    public R<AppDetailVO> detail(@PathVariable Long id) {
        return R.ok(appService.detail(id));
    }

    /**
     * 应用侧接入指引：权威端点地址 + 已登记的协议参数 + 按协议的配置步骤与排查顺序。
     *
     * <p>本接口补齐接入向导未覆盖的应用侧配置。{@link #templates()} 预填本平台一侧的取值，
     * 管理员仍需在应用侧的 OIDC 库 / SAML SP 设置页逐项配置，而典型配置错误
     * （回调地址差一个尾斜杠、entityID 差一个字符）在保存期不报错，仅在用户发起登录时失败。</p>
     *
     * <p>权限与 {@link #detail} 同为 {@code app:read}（前缀推导），不新增权限点：
     * 它读的是同一份应用配置，只是换成接入方视角排版。<b>响应里没有密钥明文</b>，
     * 只有「是否签发过密钥」的布尔位。</p>
     */
    @Operation(summary = "应用接入指引：端点地址、已登记协议参数、应用侧配置步骤与排查顺序")
    @GetMapping("/{id}/onboarding")
    public R<AppOnboardingVO> onboarding(@PathVariable Long id) {
        return R.ok(appOnboardingService.onboarding(id));
    }

    /**
     * 单个应用的用量：限流额度与当前窗口计数 + 窗口内归属本应用的审计事件聚合。
     *
     * <p>不新增权限点：{@code ApiAccessRules} 对本前缀的 GET 按前缀推出 {@code app:read}，
     * 与 {@link #detail} 同一个码。用量是聚合计数，不比应用详情更敏感。</p>
     */
    @Operation(summary = "应用用量：限流额度、当前窗口计数与审计事件聚合")
    @GetMapping("/{id}/usage")
    public R<AppUsageVO> usage(@PathVariable Long id,
                               @RequestParam(required = false) Integer days) {
        return R.ok(appService.usage(id, days));
    }

    /**
     * 用量导出 CSV。长表形态（一行一个「维度 + 取值 + 计数」），而不是把按天、按类型、按结果
     * 拼成三段各自带表头的宽表：三段表头会使 Excel 只识别第一段，且无法建立透视表。
     *
     * <p>权限与 {@link #usage} 同为 {@code app:read}：导出的是同一份聚合，不是原始流水。
     * 原始审计流水的导出在 {@code /api/v1/audit/logs/export}，那里要 {@code audit:export}。</p>
     */
    @Operation(summary = "导出应用用量 CSV")
    @GetMapping(value = "/{id}/usage/export", produces = "text/csv;charset=UTF-8")
    public void exportUsage(@PathVariable Long id,
                            @RequestParam(required = false) Integer days,
                            HttpServletResponse response) {
        AppUsageVO usage = appService.usage(id, days);
        response.setContentType("text/csv;charset=UTF-8");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        // 文件名里的 code 来自应用编码，保存时被 @Pattern 限成字母数字下划线中划线，
        // 不含引号与换行，拼进响应头不会被截断成第二个头
        response.setHeader("Content-Disposition",
                "attachment; filename=\"app-usage-" + usage.getCode() + ".csv\"");
        StringBuilder csv = new StringBuilder(4096);
        csv.append(String.join(",", USAGE_CSV_COLUMNS)).append('\n');
        appendUsageRow(csv, usage, "summary", "totalEvents", usage.getTotalEvents());
        appendUsageRow(csv, usage, "summary", "rateLimitRpm", usage.getRateLimitRpm());
        appendUsageRow(csv, usage, "summary", "rateLimitUsed", usage.getRateLimitUsed());
        for (AppUsageVO.DailyPoint point : usage.getDaily()) {
            appendUsageRow(csv, usage, "daily", point.getDate(), point.getCount());
        }
        usage.getByEventType().forEach((key, count) -> appendUsageRow(csv, usage, "eventType", key, count));
        usage.getByResult().forEach((key, count) -> appendUsageRow(csv, usage, "result", key, count));
        try {
            OutputStream out = response.getOutputStream();
            // BOM 供 Excel 识别编码：缺少 BOM 时中文应用名在 Windows 上按 GBK 解码，显示为错误字符
            out.write(UTF8_BOM);
            out.write(csv.toString().getBytes(StandardCharsets.UTF_8));
            out.flush();
        } catch (IOException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "导出应用用量失败: " + e.getMessage(), e);
        }
    }

    private static void appendUsageRow(StringBuilder csv, AppUsageVO usage,
                                       String dimension, String key, Object count) {
        usageCell(csv, usage.getAppId());
        usageCell(csv, usage.getCode());
        usageCell(csv, usage.getName());
        usageCell(csv, usage.getClientId());
        usageCell(csv, usage.getProtocol());
        usageCell(csv, usage.getDays());
        usageCell(csv, usage.getFrom());
        usageCell(csv, dimension);
        usageCell(csv, key);
        usageCell(csv, count);
        csv.append('\n');
    }

    private static void usageCell(StringBuilder csv, Object value) {
        if (csv.charAt(csv.length() - 1) != '\n') {
            csv.append(',');
        }
        csv.append(usageEscape(value == null ? "" : String.valueOf(value)));
    }

    /** 与审计导出同一套：先中和公式注入，再按 RFC 4180 包引号。应用名与事件类型都是外部可控文本。 */
    private static String usageEscape(String raw) {
        String value = CsvUtils.neutralize(raw);
        if (value.indexOf('"') < 0 && value.indexOf(',') < 0 && value.indexOf('\n') < 0 && value.indexOf('\r') < 0) {
            return value;
        }
        return '"' + value.replace("\"", "\"\"") + '"';
    }

    @Operation(summary = "创建应用，OIDC/OAUTH2_PROXY/API 协议会返回一次性 client_secret 明文")
    @PostMapping
    public R<AppDetailVO> create(@Valid @RequestBody AppUpsertRequest request) {
        SecurityUtils.requirePermission(PERMISSION);
        return R.ok(appService.create(request));
    }

    @Operation(summary = "更新应用")
    @PutMapping("/{id}")
    public R<AppDetailVO> update(@PathVariable Long id, @Valid @RequestBody AppUpsertRequest request) {
        SecurityUtils.requirePermission(PERMISSION);
        return R.ok(appService.update(id, request));
    }

    @Operation(summary = "启用/停用应用：ACTIVE/DISABLED/ARCHIVED")
    @PatchMapping("/{id}/status")
    public R<Void> changeStatus(@PathVariable Long id, @Valid @RequestBody AppStatusRequest request) {
        SecurityUtils.requirePermission(PERMISSION);
        appService.changeStatus(id, request);
        return R.ok();
    }

    @Operation(summary = "删除应用（逻辑删除）")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERMISSION_DELETE);
        appService.delete(id);
        return R.ok();
    }

    @Operation(summary = "轮换客户端密钥，新密钥明文仅本次返回，旧密钥进入宽限期")
    @PostMapping("/{id}/secret/rotate")
    public R<AppSecretVO> rotateSecret(@PathVariable Long id,
                                       @Valid @RequestBody(required = false) AppSecretRotateRequest request) {
        SecurityUtils.requirePermission(PERMISSION);
        return R.ok(appService.rotateSecret(id, request));
    }

    /**
     * 用当前会话为本应用换取一张直发 JWT（仅 {@code protocol = JWT} 的应用）。
     *
     * <p><b>刻意没有 {@code requirePermission}。</b>这是自助动作：能登录的人就能换一张只代表
     * <b>他自己</b>的令牌，与「能不能改这个应用的配置」无关。{@code ApiAccessRules} 把它登记成
     * {@code any(POST, /api/v1/apps/{code}/jwt)}，唯一权威在 {@code JwtDirectTokenService}：
     * 同租户查找 + 主体同租户断言（平台管理员切租户也签不了别的租户的应用）+ 协议/状态检查
     * + {@code AppAccessGuard} 的授权模式判定。
     * 若在这里再加一道 {@code app:write}，普通员工就在过滤链或这里被挡，而这个能力与他们无关。</p>
     *
     * <p>路径参数用应用编码而不是主键：接入方（后端服务）手里只有编码与令牌，没有我们的自增 id。</p>
     */
    @Operation(summary = "使用当前会话为 JWT 协议应用签发一张令牌")
    @PostMapping("/{code}/jwt")
    public R<JwtDirectTokenVO> issueJwt(@PathVariable String code, HttpServletRequest request) {
        return R.ok(jwtDirectTokenService.issue(code, SecurityUtils.requirePrincipal(),
                IpUtils.clientIp(request)));
    }
}
