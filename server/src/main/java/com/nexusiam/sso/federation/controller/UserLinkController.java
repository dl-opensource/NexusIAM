package com.nexusiam.sso.federation.controller;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.sso.federation.dto.UserLinkCreateRequest;
import com.nexusiam.sso.federation.dto.UserLinkQuery;
import com.nexusiam.sso.federation.dto.UserLinkStatusRequest;
import com.nexusiam.sso.federation.service.UserLinkService;
import com.nexusiam.sso.federation.vo.UserLinkVO;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 用户与上游身份的关联（{@code nxi_user_link}）。
 *
 * <p>两组端点混在一个控制器里，门禁不同：</p>
 * <ul>
 *   <li>{@code /mine*} 是员工自助：登录即可（{@code ApiAccessRules} 里显式登记为 any），
 *       服务层按 {@code currentUserId} 收口，只能看见和解开自己的关联；</li>
 *   <li>其余是管理端，归 {@code upstream} 模块，按 read/write/delete 推导。</li>
 * </ul>
 *
 * <p>解绑是可能把人锁在账号外面的操作：服务层会先确认这个用户还有别的口令凭据或别的可用关联，
 * 没有就拒绝，管理员必须显式带 {@code force=true}。自助端点<b>永远不接受 force</b>——
 * 让用户自己把自己唯一的登录方式解掉，事后他无法自救。</p>
 *
 * <p>启停与解绑是两件事：停用保留关联记录、可随时恢复，登录链路会当场拒绝停用的关联；
 * 解除则是删掉记录，下次上游登录会重新走一遍关联策略。想把人暂时挡在门外用停用，
 * 想彻底断开用解除。</p>
 */
@Tag(name = "账号关联", description = "用户与上游身份的关联：管理端查询/建立/解除，以及员工自助查看与解绑")
@RestController
@RequestMapping("/api/v1/user-links")
@RequiredArgsConstructor
public class UserLinkController {

    private final UserLinkService userLinkService;

    // ============================== 管理端 ==============================

    @Operation(summary = "分页查询账号关联，返回解绑是否被阻断及原因")
    @GetMapping
    public R<PageResult<UserLinkVO>> page(UserLinkQuery query) {
        return R.ok(userLinkService.page(SecurityUtils.currentTenantId(), query));
    }

    @Operation(summary = "关联详情，含上游原始资料")
    @GetMapping("/{id}")
    public R<UserLinkVO> get(@PathVariable Long id) {
        return R.ok(userLinkService.get(SecurityUtils.currentTenantId(), id));
    }

    @Operation(summary = "手工建立关联；上游身份已属于别人时拒绝")
    @PostMapping
    public R<Long> create(@Valid @RequestBody UserLinkCreateRequest request) {
        SecurityUtils.requirePermission("upstream:write");
        return R.ok(userLinkService.create(SecurityUtils.currentTenantId(), request));
    }

    @Operation(summary = "解除关联；这是用户唯一登录方式时会被拒绝，需显式 force=true")
    @DeleteMapping("/{id}")
    public R<Void> unlink(@PathVariable Long id,
                          @Parameter(description = "强制解绑，跳过「唯一登录方式」保护")
                          @RequestParam(defaultValue = "false") boolean force) {
        SecurityUtils.requirePermission("upstream:delete");
        userLinkService.unlink(SecurityUtils.currentTenantId(), id, force);
        return R.ok();
    }

    @Operation(summary = "启用/停用一条关联；停用后用它登录会被当场拒绝，关联本身保留，可随时重新启用")
    @PatchMapping("/{id}/status")
    public R<Void> changeStatus(@PathVariable Long id, @Valid @RequestBody UserLinkStatusRequest request) {
        SecurityUtils.requirePermission("upstream:write");
        userLinkService.changeStatus(SecurityUtils.currentTenantId(), id, request.getStatus());
        return R.ok();
    }

    // ============================== 员工自助 ==============================

    @Operation(summary = "我自己的上游账号关联",
            description = "按归属租户取：平台管理员切换到别的租户期间，自己的关联仍然来自自己所属的租户。")
    @GetMapping("/mine")
    public R<List<UserLinkVO>> mine() {
        return R.ok(userLinkService.listMine(SecurityUtils.homeTenantId(), SecurityUtils.currentUserId()));
    }

    @Operation(summary = "解除我自己的某条上游关联；若这是唯一的登录方式会被拒绝",
            description = "按归属租户定位：跨租户的 id 会得到与不存在相同的 404，不泄露「该 id 在别的租户存在」。")
    @DeleteMapping("/mine/{id}")
    public R<Void> unlinkMine(@PathVariable Long id) {
        userLinkService.unlinkMine(SecurityUtils.homeTenantId(), SecurityUtils.currentUserId(), id);
        return R.ok();
    }
}
