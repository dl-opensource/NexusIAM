package com.nexusiam.common.tenant;

/**
 * 返回给调用方时需要补上租户编码的视图对象。
 *
 * <p>数据行上权威的是 {@code tenant_id}，编码要查租户表才有。让视图实现这个接口，调度器就能
 * 按<b>每条记录自己的</b> tenantId 去解析 —— 不能统一填调用方所属租户，因为权限点列表默认
 * 会同时返回平台目录（{@code tenant_id = 0}）与本租户的副本，两者编码不同。</p>
 */
public interface TenantStamped {

    /** 这条数据属于哪个租户。 */
    Long getTenantId();

    /** 由调度器回填，业务代码不需要自己设置。 */
    void setTenantCode(String tenantCode);
}
