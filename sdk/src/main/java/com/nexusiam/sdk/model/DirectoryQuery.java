package com.nexusiam.sdk.model;

/**
 * 目录同步的统一入参：只有一个租户编码。
 *
 * <p>不继承 {@code PageQuery}：服务端该组接口不分页，一次性返回全量。传入
 * {@code pageNum} 会被静默忽略，参数存在但不生效比参数不存在更难定位。</p>
 */
public class DirectoryQuery {

    private String tenantCode;

    /** 全平台：真实租户 + 平台级数据（{@code tenant_id = 0}）。 */
    public static DirectoryQuery all() {
        return new DirectoryQuery();
    }

    /** 仅导出指定租户；{@code "platform"} 表示仅导出平台级数据（在租户清单中为空集合）。 */
    public static DirectoryQuery tenant(String tenantCode) {
        return new DirectoryQuery().setTenantCode(tenantCode);
    }

    public String getTenantCode() {
        return tenantCode;
    }

    public DirectoryQuery setTenantCode(String tenantCode) {
        this.tenantCode = tenantCode;
        return this;
    }
}
