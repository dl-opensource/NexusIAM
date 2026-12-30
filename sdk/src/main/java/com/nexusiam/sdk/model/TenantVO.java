package com.nexusiam.sdk.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.LocalDateTime;

/**
 * 租户。
 *
 * <p>非平台租户的应用调用 {@code tenants().list(...)} 仅返回自身一条，
 * 分页被服务端收敛为 1/1，无法读出平台租户总数。该行为是刻意设计。</p>
 *
 * <p>{@code isDefault} 必须显式指定 JSON 名：记录组件的 {@code isDefault()} 访问器会被
 * Jackson 的 {@code is} 前缀规则处理为 {@code default}，而服务端 Lombok 的
 * {@code getIsDefault()} 序列化为 {@code isDefault}，名称不一致会静默反序列化为 null。</p>
 *
 * <p><b>四项配额（{@code maxUsers / maxApps / maxStorageBytes / maxApiRpm}）一律 {@code 0 = 不限}。</b>
 * 平台租户（{@code tenant_id = 0}）在 {@code nxi_tenant} 中没有行，四项配额对其恒为不受限，
 * 因此平台租户记录上的四个配额值无意义。</p>
 *
 * <p><b>{@code expired} 与 {@code status} 相互独立</b>：租户状态可能仍为 {@code ACTIVE}，而到期时间已过、
 * 请求一律被拒（HTTP 403 + 业务码 {@code 3007}）。仅读取 {@code status} 会将这类 403 误判为系统故障，
 * 因此两者必须分开展示。{@code daysToExpire} 为 null 表示不设到期；{@code portalUrl} 是服务端拼接的
 * 门户根地址（{@code {base}/t/{code}}），<b>前端不得按编码自行拼接</b>，多域名与路径前缀部署时会指向错误地址。</p>
 *
 * <p><b>主体身份三项字段必须一起读取</b>：{@code socialCreditCode} 的含义完全由 {@code credentialType} 决定
 * （{@code USCC} = 大陆 18 位统一社会信用代码、{@code OVERSEAS} = 境外注册号码、{@code NONE} = 无登记号码）。
 * 将其作为统一的社会信用代码列展示或用于对账，会把境外号码当作信用代码。
 * {@code NONE} 时号码必为 null；{@code USCC} 时服务端已按 GB 32100-2015 校验校验位。
 * {@code legalName} 为登记全称，与展示用的 {@code name} 可以不同，对账以 {@code legalName} 为准。
 * {@code tenantType} 的取值集合见服务端 {@code SubjectIdentity.TYPES}。</p>
 */
public record TenantVO(
        Long id,
        String code,
        String name,
        String displayName,
        String tenantType,
        String credentialType,
        String socialCreditCode,
        String legalName,
        String status,
        String plan,
        String defaultLocale,
        String domain,
        String contactName,
        String contactEmail,
        String contactPhone,
        @JsonProperty("isDefault") Boolean isDefault,
        Boolean federationEnabled,
        Integer maxUsers,
        Integer maxApps,
        Long maxStorageBytes,
        Integer maxApiRpm,
        LocalDateTime expireAt,
        Boolean expired,
        Long daysToExpire,
        String portalUrl,
        String remark,
        LocalDateTime createdAt,
        LocalDateTime updatedAt) {
}
