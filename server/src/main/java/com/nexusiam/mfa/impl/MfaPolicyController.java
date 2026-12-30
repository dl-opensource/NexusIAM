package com.nexusiam.mfa.impl;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.mfa.impl.dto.MfaPolicySaveRequest;
import com.nexusiam.mfa.impl.entity.MfaPolicyEntity;
import com.nexusiam.mfa.impl.vo.MfaPolicyVO;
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

/**
 * MFA 策略管理。
 *
 * <p>与用户自助的 {@code /api/v1/mfa/**} 分开挂载：那条路径在 ApiAccessRules 里是
 * "登录即可访问"，策略配置挂在该路径会使任何登录用户都能修改本租户的认证强度。
 * 此处走 {@code mfa} 模块的 read/write/delete 门禁。</p>
 */
@Tag(name = "MFA 策略", description = "多因子认证的触发模式、因子优先级、风险阈值与可信设备免验期")
@RestController
@RequestMapping("/api/v1/mfa-policies")
@RequiredArgsConstructor
public class MfaPolicyController {

    private final MfaPolicyService mfaPolicyService;

    /** 表单下拉的取值来源，避免前端硬编码因子与模式而形成不一致的副本。 */
    public record Options(List<String> modes, List<String> factors) {
    }

    @Operation(summary = "分页查询 MFA 策略",
            description = "结果包含平台级策略（tenant_id=0），一律只读。其中被标记为默认的那一条，"
                    + "只在本租户没有自己的生效默认策略时才对本租户生效。")
    @GetMapping
    public R<PageResult<MfaPolicyVO>> page(PageQuery query, @RequestParam(required = false) String mode) {
        return R.ok(mfaPolicyService.page(SecurityUtils.currentTenantId(), query.getKeyword(), mode,
                        query.getPageNum(), query.getPageSize())
                .map(MfaPolicyVO::from));
    }

    @Operation(summary = "本租户可见的全部 MFA 策略（含平台级），供应用绑定策略时的下拉使用",
            description = "与分页查询同一口径，包含 tenant_id=0 的平台级策略：它们同样可以被应用绑定，"
                    + "过去这个下拉里没有平台级策略，于是「给应用绑平台默认策略」根本做不到。")
    @GetMapping("/all")
    public R<List<MfaPolicyVO>> all() {
        return R.ok(mfaPolicyService.list(SecurityUtils.currentTenantId()).stream()
                .map(MfaPolicyVO::from)
                .toList());
    }

    @Operation(summary = "可选的模式与因子清单")
    @GetMapping("/options")
    public R<Options> options() {
        return R.ok(new Options(MfaPolicyService.supportedModes(), MfaPolicyService.supportedFactors()));
    }

    @Operation(summary = "解析实际生效的策略",
            description = "按 显式指定 > 应用绑定 > 租户默认 > 平台默认 > 内置兜底 的顺序解析。"
                    + "后两档取的是被显式标记为默认（isDefault=true）的那一条，不是「id 最小的启用行」；"
                    + "任何一档命中已停用的策略都会跳过并继续向下解析。"
                    + "都没配时返回内置兜底策略，其 id 为 0、builtin 为 true，表示库里并不存在这一行。")
    @GetMapping("/effective")
    public R<MfaPolicyVO> effective(@RequestParam(required = false) Long appId,
                                    @RequestParam(required = false) Long policyId) {
        MfaPolicyEntity policy = mfaPolicyService.resolveEffective(SecurityUtils.currentTenantId(), appId, policyId);
        if (policy == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "没有可用的 MFA 策略");
        }
        return R.ok(MfaPolicyVO.from(policy));
    }

    @Operation(summary = "MFA 策略详情")
    @GetMapping("/{id}")
    public R<MfaPolicyVO> get(@PathVariable Long id) {
        MfaPolicyEntity policy = mfaPolicyService.findById(id);
        if (policy == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "MFA 策略不存在");
        }
        return R.ok(MfaPolicyVO.from(policy));
    }

    @Operation(summary = "新建 MFA 策略", description = "同租户内策略名唯一；CONDITIONAL 模式必须提供 conditions")
    @PostMapping
    public R<MfaPolicyVO> create(@Valid @RequestBody MfaPolicySaveRequest request) {
        SecurityUtils.requirePermission("mfa:write");
        return R.ok(MfaPolicyVO.from(
                mfaPolicyService.create(SecurityUtils.currentTenantId(), request.toEntity())));
    }

    @Operation(summary = "更新 MFA 策略", description = "全量替换；平台级策略只能由平台管理员修改")
    @PutMapping("/{id}")
    public R<MfaPolicyVO> update(@PathVariable Long id, @Valid @RequestBody MfaPolicySaveRequest request) {
        SecurityUtils.requirePermission("mfa:write");
        return R.ok(MfaPolicyVO.from(
                mfaPolicyService.update(SecurityUtils.currentTenantId(), id, request.toEntity())));
    }

    @Operation(summary = "设为默认策略",
            description = "生效解析只认被显式标记为默认的那一条，同租户内至多一条。"
                    + "切换会先清掉本租户原有的默认位，再置上这一条；平台级策略只能由平台管理员切换。"
                    + "已停用的策略不能设为默认，请先启用它。")
    @PostMapping("/{id}/default")
    public R<MfaPolicyVO> markDefault(@PathVariable Long id) {
        SecurityUtils.requirePermission("mfa:write");
        return R.ok(MfaPolicyVO.from(mfaPolicyService.markDefault(SecurityUtils.currentTenantId(), id)));
    }

    @Operation(summary = "删除 MFA 策略",
            description = "删除后引用它的应用会回落到租户默认或平台级策略。默认策略本身不允许删除，请先切换默认策略。")
    @DeleteMapping("/{id}")
    public R<Void> delete(@PathVariable Long id) {
        SecurityUtils.requirePermission("mfa:delete");
        mfaPolicyService.delete(SecurityUtils.currentTenantId(), id);
        return R.ok();
    }
}
