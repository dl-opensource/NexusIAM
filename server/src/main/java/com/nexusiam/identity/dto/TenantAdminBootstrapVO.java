package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Getter;

/**
 * 租户首个管理员的创建结果，含<b>一次性</b>明文口令。
 *
 * <p>口令只在这一个响应体中存在：库中存哈希，不写日志，不进审计明细，不进缓存。
 * 响应发出且前端结果弹窗关闭后，明文无法再次取得，因此没有任何存储可在事后被读取，
 * 其它管理员也无法再次查看。</p>
 *
 * <p><b>刻意不加 {@code @Data}、不加 {@code @ToString}。</b>Lombok 生成的 {@code toString()}
 * 会拼入每一个字段，一旦出现 {@code log.info("{}", vo)}、将其写入异常消息，
 * 或被统一响应日志切面打印，租户最高权限账号的口令即进入日志文件，
 * 其影响大于本功能自身的收益。不生成 {@code toString} 时默认使用
 * {@code Object.toString()}，只打印类名和 identity hash。
 * 同理，本类的 {@link #password} <b>不得</b>写入审计明细：审计只记录「已生成」这一布尔值。</p>
 *
 * <p>不提供登录地址字段。拼接地址需要读取请求的 scheme 与 host，而两层 nginx 之下
 * 内层看到的 {@code $scheme} 恒为 http、{@code Host} 可能是上游名，
 * 拼接结果不正确。前端持有准确的 {@code window.location.origin}，由其拼接。</p>
 */
@Getter
@Builder
@Schema(description = "租户首个管理员创建结果；明文口令只在本响应中出现一次")
public class TenantAdminBootstrapVO {

    private final Long tenantId;
    private final String tenantCode;
    private final String tenantName;

    private final Long userId;
    private final String username;
    private final String displayName;
    private final String email;

    @Schema(description = "系统生成的初始口令明文。只在这一个响应里存在：不落库、不进缓存、不写日志、不进审计明细")
    private final String password;

    @Schema(description = "是否强制首次登录改密，本接口恒为 true")
    private final boolean mustChangePassword;

    @Schema(description = "已授予的内置角色编码")
    private final String roleCode;
}
