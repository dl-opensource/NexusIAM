package com.nexusiam.common.tenant;

/**
 * 租户配额守卫 SPI。由身份模块实现，供 Web 层（请求过滤器）在**每个请求**上判一次接口速率配额。
 *
 * <p><b>为什么是 SPI 而不是直接注入实现。</b>{@link com.nexusiam.common.web.TenantResolveFilter}
 * 所在层不认识身份模块的任何服务类，而 {@code TenantQuotaService} 需要
 * {@code AppMapper} / {@code FileAssetMapper} 这些身份与应用模块的装配，反向依赖会颠倒依赖方向，
 * 过滤器只依赖本接口，与 {@code TenantResolver} / {@code AppTenantDirectory} 同一范式：
 * 模块未装配（例如只运行协议端点）时过滤器取得不到实现，直接放行。</p>
 *
 * <p><b>只暴露「接口速率」这一项。</b>用户数 / 应用数 / 存储量三项都是在具体的写入动作里
 * 判定的（建号、建应用、上传），这些位置本身位于业务层，直接调用实现类。速率是唯一
 * 不作用于单个动作、而作用于每个请求的配额，也只有它需要在过滤器中查询。</p>
 */
public interface TenantQuotaGuard {

    /**
     * 为一次请求计一次数并判阈值。
     *
     * <p>调用方（过滤器）负责把 {@link ApiQuota#allowed()} 为 {@code false} 的结果转成响应，
     * 本方法<b>不抛异常</b>：过滤器里抛出的 {@code BizException} 不会被
     * {@code @ControllerAdvice} 接住，只会变成一个 500 语义的空响应。</p>
     *
     * @param tenantId 请求解析到的租户（{@link TenantContext#tenantId()}）。平台租户（0）与
     *                 不存在的租户一律视为不限
     */
    ApiQuota acquireApiRequest(long tenantId);

    /**
     * 为一次<b>协议端点</b>请求按应用计一次数并判阈值。
     *
     * <p>与 {@link #acquireApiRequest} 是两道独立的限制，同时生效：租户配额约束该客户的总量，
     * 应用配额约束单个接入方的用量。只有租户一道时，一个失控的定时任务即可耗尽整租户的
     * API 配额，其余应用一并返回 429，而该任务所属应用的额度仍显示充足。</p>
     *
     * <p>入参是 {@code client_id} 而非应用主键：协议层过滤器只持有该值（表单参数或 Basic 头），
     * 归属租户与上限由实现方反查。查不到（未注册的 client_id）一律视为不限，该输入属正常情形，
     * 由授权服务器返回 {@code invalid_client}，不应在此返回 429。</p>
     *
     * <p>与租户配额同样 <b>fail open</b>：配额是商业约束不是安全边界，理由见
     * {@code TenantQuotaService#acquireApiRequest}。本方法同样<b>不抛异常</b>。</p>
     */
    ApiQuota acquireAppRequest(String clientId);

    /**
     * 一次计数的结果。
     *
     * @param allowed           是否放行
     * @param limit             本租户的配额（每分钟请求数），0 表示不限
     * @param used              本次计数在窗口内累计到第几次（不限时为 0）
     * @param retryAfterSeconds 拒绝时建议的重试等待秒数
     */
    record ApiQuota(boolean allowed, int limit, long used, long retryAfterSeconds) {

        /** 不限（平台租户、未配置配额、或存储后端不可用时的放行）。 */
        public static ApiQuota unlimited() {
            return new ApiQuota(true, 0, 0, 0);
        }

        public static ApiQuota allowed(int limit, long used) {
            return new ApiQuota(true, limit, used, 0);
        }

        public static ApiQuota rejected(int limit, long used, long retryAfterSeconds) {
            return new ApiQuota(false, limit, used, retryAfterSeconds);
        }
    }
}
