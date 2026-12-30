package com.nexusiam.common.tenant;

import java.util.Optional;

/**
 * 按 OIDC 设备码流程的 {@code user_code} 反查它所属的租户。由 auth/oidc 模块实现。
 *
 * <p><b>该接口存在的原因。</b>协议端点在 {@code TenantResolveFilter.isInternalPath} 中被置为
 * {@code tenantBypass = true}，租户只能从请求自身携带的凭据推导。设备码流程分两步，
 * 只有第二步带 {@code client_id}：</p>
 *
 * <ol>
 *   <li>{@code POST /oauth2/device_verification}：用户在浏览器中手动输入 {@code user_code}。
 *       该步骤<b>不含任何 client_id</b>，回落默认租户即读错 cookie：
 *       会话 Cookie 按租户拆分后，租户 B 的用户在设备上确认授权时
 *       会读到默认租户的会话，或被要求使用默认租户的账号登录。</li>
 *   <li>同意页 POST 回 {@code /oauth2/device_verification}：表单携带 {@code client_id}，
 *       由 {@link AppTenantDirectory} 分支解析，结果正确。</li>
 * </ol>
 *
 * <p>与 {@link AppTenantDirectory} 同一范式：接口在 common、实现在具体协议模块，
 * 避免 common 反向依赖 Spring Authorization Server。</p>
 */
public interface DeviceCodeTenantDirectory {

    /**
     * {@code user_code} 对应的授权请求属于哪个租户；查不到返回 empty。
     *
     * <p>empty 合并了「短码不存在、已过期、已被确认」三种情形，调用方对它们的处置完全一样：
     * 回落到域名/默认租户，让 SAS 自己按协议报错。这与 {@code TenantResolveFilter.Resolution}
     * 里「没有租户信号」与「显式指名却解析不出来」必须分开的做法相反 —— 短码只是一个查表键，
     * 用户没打错它就没有含义，打错了也该由设备码端点回 {@code invalid_grant} 而不是 404。</p>
     */
    Optional<Long> tenantIdOfUserCode(String userCode);
}
