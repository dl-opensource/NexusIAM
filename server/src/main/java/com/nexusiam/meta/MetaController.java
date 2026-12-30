package com.nexusiam.meta;

import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 字段目录查询端点，控制台上所有需要指定 IAM 字段的下拉框都从此处取候选项。
 *
 * <p>鉴权是「登录即可」（{@code ApiAccessRules} 里的 {@code any(GET /api/v1/meta/**)}）：目录里没有
 * 用户数据，只有字段名、中文名与分组，而消费方横跨品牌定制、身份源、应用、通知四个模块。
 * 按模块鉴权会让只有品牌权限的管理员在注册页配置里拿到空下拉框，与
 * {@code /api/v1/user-attr-schemas} 的 403 同一类问题。</p>
 */
@Tag(name = "字段目录", description = "各处「IAM 字段」下拉框的统一候选来源")
@RestController
@RequestMapping("/api/v1/meta")
@RequiredArgsConstructor
public class MetaController {

    private final IamFieldCatalog catalog;

    @Operation(summary = "按用途取 IAM 字段候选清单")
    @GetMapping("/iam-fields")
    public R<List<IamFieldOption>> iamFields(@RequestParam(name = "usage", required = false) String usage) {
        // 不声明成 required：缺参数会走全局异常处理器，吐给管理员的是 Spring 的英文原文
        if (usage == null || usage.isBlank()) {
            return R.fail(com.nexusiam.common.api.ErrorCode.BAD_REQUEST,
                    "缺少 usage 参数，可用用途 " + catalog.usages());
        }
        return R.ok(catalog.options(usage, SecurityUtils.currentTenantId()));
    }
}
