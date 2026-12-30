package com.nexusiam.sso.proxy;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 反向代理路由（Forward Auth 保护范围）的管理 API。
 *
 * <h2>权限</h2>
 * <p>{@code /api/v1/proxy-routes/**} 由 {@code ApiAccessRules} 归入 {@code sso} 模块，
 * 再由 {@code ApiPermissionAuthorizationManager} 按 HTTP 方法自动校验：
 * GET/HEAD → {@code sso:read}，POST/PUT/PATCH → {@code sso:write}，DELETE → {@code sso:delete}。
 * 因此本控制器不需要（也不应该）再手工调 {@code requirePermission}，否则会变成双重校验、
 * 两处规则日后各自漂移。</p>
 *
 * <p>一个已知的取舍：{@code POST /{id}/simulate} 与 {@code POST /simulate} 本质上是<b>只读</b>的
 * 试算，但因为 {@code ApiAccessRules} 是按 HTTP 方法而不是按路径映射权限的，它们会要求
 * {@code sso:write}。这是可接受的：能改路由的人本来就该能试算路由，反过来则不成立。</p>
 *
 * <h2>租户</h2>
 * <p>租户拦截器没有启用，所以每一条查询都必须显式带 {@code tenant_id}——这件事在
 * {@link ProxyRouteService} 里做，控制器只负责把 {@code SecurityUtils.currentTenantId()}
 * 传下去。平台管理员可以通过试算请求体里的 {@code tenantId} 字段跨租户试算，
 * 但 CRUD 一律锁在自己的租户内。</p>
 *
 * <h2>header_mappings 的字段清单</h2>
 * <p>可选的主体字段码不在本控制器上：统一字段目录（{@code GET /api/v1/meta/iam-fields?usage=proxyHeader}）
 * 出的候选项、保存期校验 {@link ProxyRouteService#validateHeaderMappings} 读的白名单，
 * 都是同一份 {@link ForwardAuthPrincipalField}，避免两个出口的候选项分叉。</p>
 *
 * <h2>这里没有反向代理</h2>
 * <p>{@code upstream_url} / {@code strip_path} 是给网关配置生成器
 * （{@code GET /forward-auth/deploy-hints}）用的描述性元数据。NexusIAM 只回答
 * 「准不准过去 + 上游该看到哪些身份头」，从不转发任何字节，也不会用 {@code upstream_url}
 * 发起出站连接。</p>
 */
@Tag(name = "反向代理路由管理",
        description = "Forward Auth 保护范围的 CRUD 与离线试算。upstream_url / strip_path 仅为网关配置元数据，本服务不做转发。")
@RestController
@RequestMapping("/api/v1/proxy-routes")
@RequiredArgsConstructor
public class ProxyRouteController {

    private final ProxyRouteService proxyRouteService;
    private final ForwardAuthSimulator simulator;

    @Operation(summary = "分页查询路由，支持按 mode / status / matchHost / appId 过滤，keyword 命中名称、前缀、host、上游地址")
    @GetMapping
    public R<PageResult<ProxyRouteVO>> page(ProxyRouteQuery query) {
        return R.ok(proxyRouteService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "查询路由详情，含应用名称与解析后的 header_mappings")
    @GetMapping("/{id}")
    public R<ProxyRouteVO> detail(@PathVariable Long id) {
        return R.ok(proxyRouteService.detail(SecurityUtils.currentTenantId(), id));
    }

    /**
     * 新建路由。
     *
     * <p>校验全部在 {@link ProxyRouteService#create} / {@link ProxyRouteService#update}
     * 共用的那段装配逻辑里，控制器不重复：
     * {@code match_path_prefix} 必须以 {@code /} 开头且不含 {@code ..}；
     * {@code mode=OAUTH2_PROXY} 时 {@code upstream_url} 必须是合法的 http(s) 地址；
     * {@code app_id} 非空时必须存在且属于当前租户；
     * {@code header_mappings} 的键必须是合法 HTTP token 且不在协议保留名单里，
     * 值必须是 {@link ForwardAuthPrincipalField} 中真实可抽取的字段。</p>
     *
     * <p>{@code required_roles} / {@code required_scopes} 是<b>白名单</b>语义，
     * 留空 = 不限制（只要登录即可），<b>不是</b>留空 = 拒绝。多个值之间是<b>或</b>关系
     * （命中任意一个即通过）。</p>
     */
    @Operation(summary = "新建路由。required_roles / required_scopes 为白名单，留空=不限制，多值之间为「或」关系。")
    @PostMapping
    public R<ProxyRouteVO> create(@Valid @RequestBody ProxyRouteSaveRequest request) {
        return R.ok(proxyRouteService.create(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "更新路由（全量覆盖，校验规则与新建一致）")
    @PutMapping("/{id}")
    public R<ProxyRouteVO> update(@PathVariable Long id,
                                  @Valid @RequestBody ProxyRouteSaveRequest request) {
        return R.ok(proxyRouteService.update(SecurityUtils.currentTenantId(), id, request));
    }

    @Operation(summary = "逻辑删除路由。删除后该路径不再有路由命中，/verify 会 fail-closed 返回 403。")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        proxyRouteService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }

    /**
     * 针对某条已存在的路由做离线试算。
     *
     * <p><b>与线上判定共用同一份代码</b>：试算走的是
     * {@link ForwardAuthEvaluator#evaluate}，也就是 {@code /forward-auth/verify} 用的那一个方法，
     * 而不是另写一套形态相似的模拟逻辑。存在漂移的试算比没有试算更危险。</p>
     *
     * <p>返回里带完整的 {@code evaluationPath}（每一步判定轨迹）与逐项的角色 / scope
     * 命中明细（{@code matchedRoles} / {@code missingRoles} / {@code matchedScopes} /
     * {@code missingScopes}），以及「如果放行会注入哪些头」的 {@code injectedHeaders}
     * （标注 STANDARD / CUSTOM 来源）。{@code matchesRequestedRoute} 明确指出
     * 最长前缀规则最终选中的<b>是否</b>为调用方指定的这条路由——「配置没生效」的常见成因
     * 是请求被另一条更长前缀的路由命中。</p>
     *
     * <p>试算<b>不</b>写审计、<b>不</b>修改 Redis 计数：它不是真实访问。</p>
     */
    @Operation(summary = "对指定路由做离线试算，复用与 /forward-auth/verify 完全相同的判定代码，"
            + "返回判定轨迹、逐项角色/scope 命中明细与将要注入的头。不写审计、不计入统计。")
    @PostMapping("/{id}/simulate")
    public R<ForwardAuthSimulateResult> simulateRoute(@PathVariable Long id,
                                                     @Valid @RequestBody ForwardAuthSimulateRequest request) {
        UserPrincipal operator = SecurityUtils.requirePrincipal();
        return R.ok(simulator.simulate(operator.getTenantId(), operator,
                SecurityUtils.isPlatformAdmin(), id, request));
    }

    /**
     * 不绑定具体路由的试算：用来回答「这个 host + path 现在归哪条规则管」。
     *
     * <p>请求体里的 {@code tenantId} 只有平台管理员可以填（用于跨租户排查）；
     * 普通管理员填了会被 {@link ForwardAuthSimulator} 以 {@code TENANT_FORBIDDEN} 拒绝，
     * 而不是静默改成本租户——静默改写会让人以为排查的是 A 租户、实际看的是 B 租户。</p>
     *
     * <p>{@code principal} 留空且 {@code useCurrentPrincipal=false} 时按<b>匿名</b>试算，
     * 这时才能观察到跨租户路由并列命中导致的 {@code AMBIGUOUS_ROUTE} 403。</p>
     */
    @Operation(summary = "不绑定路由的试算：判断某个 host + path 当前会命中哪条规则、得到什么结论。"
            + "principal 留空即按匿名试算。")
    @PostMapping("/simulate")
    public R<ForwardAuthSimulateResult> simulate(@Valid @RequestBody ForwardAuthSimulateRequest request) {
        UserPrincipal operator = SecurityUtils.requirePrincipal();
        return R.ok(simulator.simulate(operator.getTenantId(), operator,
                SecurityUtils.isPlatformAdmin(), null, request));
    }
}
