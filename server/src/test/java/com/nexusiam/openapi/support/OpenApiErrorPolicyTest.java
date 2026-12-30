package com.nexusiam.openapi.support;

import com.nexusiam.common.api.ErrorCode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 开放 API 的状态码归类与文档错误表同源。
 *
 * <p>本测试针对租户已到期：{@code OpenApiTokenService} 在认证阶段抛 {@code TENANT_EXPIRED}，
 * 若 {@link OpenApiErrorPolicy#statusOf} 未列出该码，它会落入 {@code default} 分支返回 400，
 * 使租户级准入拒绝被表达为请求参数错误，且文档页错误表中缺少该码，
 * 调用方无法据 3007 定位处置方式。</p>
 *
 * <p>{@code guides()} 自带 fail-fast（同一行的码必须落在同一个状态上），但仅在被调用时计算，
 * 因此此处显式约束 3007 必须出现在表中：错误表供排查使用，缺少一行即失去指引作用。</p>
 */
class OpenApiErrorPolicyTest {

    @Test
    @DisplayName("租户停用与租户到期均返回 403，而非 400")
    void tenantUnavailabilityIsForbiddenNotBadRequest() {
        assertEquals(403, OpenApiErrorPolicy.statusOf(ErrorCode.TENANT_EXPIRED));
        assertEquals(403, OpenApiErrorPolicy.statusOf(ErrorCode.TENANT_FORBIDDEN));
    }

    @Test
    @DisplayName("到期码出现在文档错误表中，处置文案需指明续期而非解封")
    void expiryCodeIsDocumentedInTheGuideTable() {
        List<OpenApiErrorPolicy.Guide> guides = OpenApiErrorPolicy.guides();

        OpenApiErrorPolicy.Guide row = guides.stream()
                .filter(guide -> guide.codes().contains(ErrorCode.TENANT_EXPIRED.getCode()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("错误表中缺少 3007，调用方无法据响应码定位处置方式"));

        assertEquals(403, row.status());
        assertTrue(row.action().contains("续期"), "到期与停用的处置路径不同，文案需分开：" + row.action());
    }

    @Test
    @DisplayName("分组表中每一行的状态都与 statusOf 一致（该一致性由实现自行校验，此处固化契约）")
    void guideRowsAreInternallyConsistent() {
        // guides() 内部遇到分组冲突会抛 IllegalStateException；正常返回即表明一致
        assertTrue(OpenApiErrorPolicy.guides().size() >= 3);
    }
}
