package com.nexusiam.session.impl;

import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.session.impl.entity.SessionPolicyEntity;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 会话策略管理。
 *
 * <p>两层校验必须使用同一批权限码：{@code ApiAccessRules} 已将 {@code /api/v1/session-policies} 前缀登记在
 * {@code session} 模块下（GET 要 {@code session:read}，POST/PUT 要 {@code session:write}，
 * DELETE 要 {@code session:delete}），本层按同一批权限码再校验一次。</p>
 *
 * <p>本层不得使用 {@code SecurityUtils.isTenantAdmin()} 等与外层不同的权限码：
 * {@code SECURITY_ADMIN}（内置描述为「MFA、会话、设备…」）与 {@code HELPDESK}（「会话与设备处置」）
 * 均持有 {@code session:write}，控制台按该权限码渲染编辑与删除按钮，
 * 校验口径不一致时这些操作一律返回 {@code FORBIDDEN 需要租户管理员权限}。</p>
 */
@Tag(name = "会话策略", description = "超时、并发上限、劫持检测与单点登出配置")
@RestController
@RequestMapping("/api/v1/session-policies")
@RequiredArgsConstructor
public class SessionPolicyController {

    private final SessionPolicyService sessionPolicyService;

    @Operation(summary = "分页查询会话策略",
            description = "结果包含平台级策略（tenant_id=0），一律只读。其中被标记为默认的那一条，"
                    + "只在本租户没有自己的生效默认策略时才对本租户生效。")
    @GetMapping
    public R<PageResult<SessionPolicyEntity>> page(PageQuery query,
                                                   @RequestParam(required = false) String scopeType) {
        SecurityUtils.requirePermission("session:read");
        return R.ok(sessionPolicyService.page(SecurityUtils.currentTenantId(), query.getKeyword(),
                scopeType, query.getPageNum(), query.getPageSize()));
    }

    @Operation(summary = "本租户可见的全部会话策略（含平台级）",
            description = "与分页查询同一口径，包含 tenant_id=0 的平台级策略。")
    @GetMapping("/all")
    public R<List<SessionPolicyEntity>> all() {
        SecurityUtils.requirePermission("session:read");
        return R.ok(sessionPolicyService.list(SecurityUtils.currentTenantId()));
    }

    @Operation(summary = "会话策略详情")
    @GetMapping("/{id}")
    public R<SessionPolicyEntity> get(@PathVariable Long id) {
        SecurityUtils.requirePermission("session:read");
        return R.ok(sessionPolicyService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "新建会话策略",
            description = "同租户内策略名唯一；APP/ROLE 作用域上只能有一条启用策略，"
                    + "重复时报错并指名冲突的那一条，不会静默把旧的停用。")
    @PostMapping
    public R<SessionPolicyEntity> create(@RequestBody SessionPolicyEntity form) {
        SecurityUtils.requirePermission("session:write");
        return R.ok(sessionPolicyService.create(SecurityUtils.currentTenantId(), form));
    }

    @Operation(summary = "更新会话策略", description = "全量替换；平台级策略只能由平台管理员修改")
    @PutMapping("/{id}")
    public R<SessionPolicyEntity> update(@PathVariable Long id, @RequestBody SessionPolicyEntity form) {
        SecurityUtils.requirePermission("session:write");
        return R.ok(sessionPolicyService.update(SecurityUtils.currentTenantId(), id, form));
    }

    @Operation(summary = "设为默认策略",
            description = "TENANT 作用域的生效解析只认被显式标记为默认的那一条，同租户内至多一条。"
                    + "切换会先清掉本租户原有的默认位，再置上这一条；平台级策略只能由平台管理员切换。"
                    + "APP/ROLE 作用域按 scopeId 精确命中，没有默认位；已停用的策略也不能设为默认。")
    @PostMapping("/{id}/default")
    public R<SessionPolicyEntity> markDefault(@PathVariable Long id) {
        SecurityUtils.requirePermission("session:write");
        return R.ok(sessionPolicyService.markDefault(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "删除会话策略",
            description = "默认策略本身不允许删除，请先切换默认策略。")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        SecurityUtils.requirePermission("session:delete");
        sessionPolicyService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }
}
