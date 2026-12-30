package com.nexusiam.nhi.controller;

import com.nexusiam.authz.vo.SubjectRoleVO;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.nhi.dto.AgentCredentialRotateRequest;
import com.nexusiam.nhi.dto.AgentLifecycleRequest;
import com.nexusiam.nhi.dto.AgentQuery;
import com.nexusiam.nhi.dto.AgentSaveRequest;
import com.nexusiam.nhi.dto.SubjectRoleBindRequest;
import com.nexusiam.nhi.service.NhiAgentService;
import com.nexusiam.nhi.service.NhiAgentService.AgentCredentialRotation;
import com.nexusiam.nhi.vo.AgentLifecycleEventVO;
import com.nexusiam.nhi.vo.AgentVO;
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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Set;

/**
 * AI Agent 身份（{@code nxi_agent}）管理接口。
 *
 * <p>Agent 是可自主调用工具的主体，它的生命周期跃迁因此是治理动作而不是普通的状态字段更新：
 * 每一次跃迁都会追加一条 append-only 的 {@code nxi_agent_lifecycle_event}，
 * 审查时依据它回答「该 Agent 由谁在什么时候放行、为什么被暂停」。
 * 中止类动作（SUSPEND / RESUME / DECOMMISSION）额外要求 {@code agent:suspend}，
 * 避免只持有 {@code agent:write} 的运营角色即可暂停或注销生产 Agent。</p>
 */
@Tag(name = "AI Agent 身份", description = "Agent 的 CRUD、生命周期状态机、凭证轮换、治理轨迹与角色绑定；私钥与机密段明文只在轮换响应中出现一次")
@RestController
@RequestMapping("/api/v1/agents")
@RequiredArgsConstructor
public class NhiAgentController {

    private static final String PERM_READ = "agent:read";
    private static final String PERM_WRITE = "agent:write";
    private static final String PERM_DELETE = "agent:delete";
    private static final String PERM_SUSPEND = "agent:suspend";

    private static final String ACTION_SUSPEND = "SUSPEND";
    private static final String ACTION_RESUME = "RESUME";
    private static final String ACTION_DECOMMISSION = "DECOMMISSION";

    /** 会改变 Agent 可用性的跃迁：需要比普通编辑更高的权限点。 */
    private static final Set<String> DISRUPTIVE_ACTIONS = Set.of(ACTION_SUSPEND, ACTION_RESUME, ACTION_DECOMMISSION);

    private final NhiAgentService agentService;

    @Operation(summary = "分页查询 Agent，支持按类型/信任级别/生命周期阶段/厂商模型/委派与审查逾期过滤")
    @GetMapping
    public R<PageResult<AgentVO>> page(AgentQuery query) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(agentService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "按业务侧 agent_id 查询 Agent 详情")
    @GetMapping("/by-agent-id/{agentId}")
    public R<AgentVO> getByAgentId(@PathVariable String agentId) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(agentService.getByAgentId(SecurityUtils.currentTenantId(), agentId));
    }

    @Operation(summary = "Agent 详情，凭证只回指纹与「是否已配置」，不含私钥或机密段")
    @GetMapping("/{id}")
    public R<AgentVO> get(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(agentService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "该 Agent 当前生效的角色绑定")
    @GetMapping("/{id}/roles")
    public R<List<SubjectRoleVO>> roles(@PathVariable Long id) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(agentService.roles(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "生命周期事件轨迹（最新在前），limit 缺省由服务层收敛",
            description = "该表是 append-only 的治理证据，只读不删。")
    @GetMapping("/{id}/lifecycle-events")
    public R<List<AgentLifecycleEventVO>> lifecycleEvents(@PathVariable Long id,
                                                          @RequestParam(required = false) Integer limit) {
        SecurityUtils.requirePermission(PERM_READ);
        return R.ok(agentService.lifecycleEvents(SecurityUtils.currentTenantId(), id, limit));
    }

    @Operation(summary = "注册 Agent；按凭证类型校验形状（公钥 PEM / 复用服务账号 / mTLS 指纹）")
    @PostMapping
    public R<AgentVO> create(@Valid @RequestBody AgentSaveRequest request) {
        SecurityUtils.requirePermission(PERM_WRITE);
        return R.ok(agentService.create(SecurityUtils.currentTenantId(), request,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "更新 Agent 的工具白/黑名单、数据域、预算限流与委派策略等治理字段")
    @PutMapping("/{id}")
    public R<AgentVO> update(@PathVariable Long id, @Valid @RequestBody AgentSaveRequest request) {
        SecurityUtils.requirePermission(PERM_WRITE);
        return R.ok(agentService.update(SecurityUtils.currentTenantId(), id, request,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "执行一次生命周期跃迁",
            description = "合法动作：SUBMIT_REVIEW / APPROVE / ACTIVATE / REVIEW / SUSPEND / RESUME / DECOMMISSION，"
                    + "能否跃迁由服务层的状态机表决定，非法跃迁直接拒绝。REVIEW 是特例：它不改阶段，"
                    + "只把 last_review_at 推到当前时间并留下事件。SUSPEND / RESUME / DECOMMISSION "
                    + "额外要求 agent:suspend 权限。")
    @PostMapping("/{id}/transition")
    public R<AgentVO> transition(@PathVariable Long id, @Valid @RequestBody AgentLifecycleRequest request) {
        requireTransitionPermission(request.getAction());
        return R.ok(agentService.transition(SecurityUtils.currentTenantId(), id, request.getAction(),
                request.getReason(), SecurityUtils.currentUsername()));
    }

    @Operation(summary = "暂停 Agent",
            description = "暂停立即作用于认证路径：该 Agent 的客户端密钥、JWT 断言与 mTLS 都会开始被拒绝，"
                    + "同时其名下 API Key 不再可用。可通过 RESUME 恢复。")
    @PostMapping("/{id}/suspend")
    public R<AgentVO> suspend(@PathVariable Long id,
                              @Valid @RequestBody(required = false) AgentLifecycleRequest request) {
        SecurityUtils.requirePermission(PERM_SUSPEND);
        String reason = request == null ? null : request.getReason();
        return R.ok(agentService.transition(SecurityUtils.currentTenantId(), id, ACTION_SUSPEND, reason,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "恢复被暂停的 Agent")
    @PostMapping("/{id}/resume")
    public R<AgentVO> resume(@PathVariable Long id,
                             @Valid @RequestBody(required = false) AgentLifecycleRequest request) {
        SecurityUtils.requirePermission(PERM_SUSPEND);
        String reason = request == null ? null : request.getReason();
        return R.ok(agentService.transition(SecurityUtils.currentTenantId(), id, ACTION_RESUME, reason,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "轮换 Agent 凭证",
            description = "按凭证类型分流：API_KEY 轮换其名下 Key 的机密段（key_id 不变，可带宽限期无损切换）、"
                    + "JWT_BEARER / MTLS 换验签公钥（旧公钥立即失效）、CLIENT_SECRET 换所复用服务账号的密钥。"
                    + "新明文只在本响应中出现一次，之后无法再次获取；无论哪一类都会追加一条 ROTATE 生命周期事件，"
                    + "凭证轮换属入侵后的标准处置动作，缺少事件轨迹将无法确定新凭证的启用时间。")
    @PostMapping("/{id}/rotate-credential")
    public R<AgentCredentialRotation> rotateCredential(@PathVariable Long id,
                                                       @Valid @RequestBody(required = false)
                                                       AgentCredentialRotateRequest request) {
        SecurityUtils.requirePermission(PERM_WRITE);
        return R.ok(agentService.rotateCredential(SecurityUtils.currentTenantId(), id, request,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "注销 Agent（逻辑删除）",
            description = "force=false 时，仍持有生效中 API Key 或仍是某条在途委派受托方的 Agent 会被拒绝删除；"
                    + "force=true 会连带吊销其名下 Key 与作为受托方的全部委派 —— 这是不可逆的。")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id,
                          @RequestParam(required = false, defaultValue = "false") boolean force) {
        SecurityUtils.requirePermission(PERM_DELETE);
        agentService.delete(SecurityUtils.currentTenantId(), id, force, SecurityUtils.currentUsername());
        return R.ok();
    }

    @Operation(summary = "全量替换 Agent 的角色绑定（传空列表表示解绑全部），返回替换后的生效角色列表")
    @PostMapping("/{id}/roles")
    public R<List<SubjectRoleVO>> bindRoles(@PathVariable Long id,
                                            @Valid @RequestBody SubjectRoleBindRequest request) {
        SecurityUtils.requirePermission(PERM_WRITE);
        return R.ok(agentService.bindRoles(SecurityUtils.currentTenantId(), id, request,
                SecurityUtils.currentUsername()));
    }

    @Operation(summary = "回收单个角色绑定，返回受影响行数")
    @DeleteMapping("/{id}/roles/{roleId}")
    public R<Integer> unbindRole(@PathVariable Long id,
                                 @PathVariable Long roleId,
                                 @RequestParam(required = false) String reason) {
        SecurityUtils.requirePermission(PERM_WRITE);
        return R.ok(agentService.unbindRole(SecurityUtils.currentTenantId(), id, roleId, reason,
                SecurityUtils.currentUsername()));
    }

    /**
     * 中止类跃迁必须走 {@code agent:suspend}：否则只持有编辑权限的角色也能暂停或注销生产 Agent，
     * 其影响面与直接删除账号相同。动作大小写与空白由服务层归一，这里先按同样的规则比对。
     */
    private void requireTransitionPermission(String action) {
        String normalized = action == null ? null : action.trim().toUpperCase();
        if (normalized != null && DISRUPTIVE_ACTIONS.contains(normalized)) {
            SecurityUtils.requirePermission(PERM_SUSPEND);
            return;
        }
        SecurityUtils.requirePermission(PERM_WRITE);
    }
}
