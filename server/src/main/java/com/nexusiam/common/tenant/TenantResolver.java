package com.nexusiam.common.tenant;

import java.time.LocalDateTime;
import java.util.Optional;

/**
 * 租户解析 SPI。由身份模块实现，供过滤器/网关按域名、请求头、路径解析租户。
 */
public interface TenantResolver {

    /** 按租户编码解析。 */
    Optional<TenantInfo> resolveByCode(String code);

    /** 按访问域名解析（支持自定义域名与租户子域）。 */
    Optional<TenantInfo> resolveByDomain(String host);

    /** 按租户 ID 解析。 */
    Optional<TenantInfo> resolveById(Long tenantId);

    /** 默认租户，用于未携带任何租户标识的请求。 */
    Optional<TenantInfo> resolveDefault();

    /**
     * 一次请求判定租户可用性所需的全部信息。
     *
     * <p>{@code expireAt} 是<b>判定输入</b>而不是展示字段：到期是时间的函数，把到期时刻带进
     * 解析结果后，每个请求各自重算一次，就不需要依赖「到期那一刻把缓存失效掉」——
     * 60 秒的本地正缓存足以让一枚已经作废的租户再活一分钟。</p>
     */
    record TenantInfo(Long id, String code, String name, String status, boolean federationEnabled,
                      LocalDateTime expireAt, Integer maxApiRpm) {

        /** 不设到期时间的租户：永不过期。既有调用方与测试沿用这个构造。 */
        public TenantInfo(Long id, String code, String name, String status, boolean federationEnabled) {
            this(id, code, name, status, federationEnabled, null, 0);
        }

        /** 不限额的租户（接口速率默认 0 = 不限）。 */
        public TenantInfo(Long id, String code, String name, String status, boolean federationEnabled,
                          LocalDateTime expireAt) {
            this(id, code, name, status, federationEnabled, expireAt, 0);
        }

        /**
         * 接口速率配额（每分钟请求数），0 表示不限。
         *
         * <p>它跟着解析结果一起出去，是因为限流发生在<b>每个请求</b>的过滤器里：
         * 再去 {@code nxi_tenant} 查一次等于把配额架在数据库上，而这是解析器 60 秒正缓存
         * 已经付过的代价。代价是该值的生效有最多 60 秒延迟，改完配额不用重启，稍等一下即生效。</p>
         */
        public int apiRpm() {
            return maxApiRpm == null ? 0 : Math.max(0, maxApiRpm);
        }

        /** 状态位是 ACTIVE，与到期无关。用来把「被停用」与「已到期」分开报给调用方。 */
        public boolean isStatusActive() {
            return "ACTIVE".equalsIgnoreCase(status);
        }

        /**
         * 到期时刻已过。<b>等于</b>到期时刻也算到期：{@code expireAt} 是「可以用到这一刻为止」的
         * 语义，越过一秒就不该再放行。
         */
        public boolean isExpired() {
            return expireAt != null && !expireAt.isAfter(LocalDateTime.now());
        }

        /**
         * 租户整体是否可用 = 状态是 ACTIVE <b>且</b> 未到期。
         *
         * <p>本方法是全平台租户可用性的唯一判据。消费点：{@code TenantResolveFilter}
         * （每个 Web 请求）、{@code ActAsTenantFilter}（平台管理员切换）、以及三条机器凭据链
         * （{@code OpenApiTokenService} / {@code ScimGuard} / {@code SyncCallbackService}）。
         * 到期并入这里，几条链路自动同时生效，不会有「登录被拦、切租户却进得去」这种裂缝。</p>
         *
         * <p><b>机器凭据链必须各自再判一次，过滤器那一路对它们弃权。</b>过滤器只能按
         * {@code X-Tenant-Code} / {@code /t/} 路径 / 协议端点的 {@code client_id} / 域名解析租户，
         * 而开放 API、SCIM 与身份源回调的调用方用的是平台域名、不带任何租户信号，租户要等各自的
         * 认证环节从凭据里反查出来——过滤器解出的是默认租户，不是归属租户，判它就是判错了对象
         * （默认租户一到期，全平台所有租户的集成一起 403）。所以
         * {@code TenantResolveFilter.isCredentialScopedPath} 在这三条路径上提前弃权，判定落在
         * {@code OpenApiTokenService.requireActiveTenantCode}、{@code ScimGuard.requireTenantId} 与
         * {@code SyncCallbackService.requireActiveSourceTenant}。少一处，那个租户停用/到期后
         * 它自己的集成仍然能读写自己的目录。</p>
         */
        public boolean isActive() {
            return isStatusActive() && !isExpired();
        }
    }
}
