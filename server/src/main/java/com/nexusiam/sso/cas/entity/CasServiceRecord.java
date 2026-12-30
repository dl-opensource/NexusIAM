package com.nexusiam.sso.cas.entity;

import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * CAS 服务注册表 nxi_cas_service。
 *
 * <p>每一条记录描述一个被允许走 CAS 协议登录的下游服务：{@code serviceUrlPattern} 是
 * service 参数的白名单正则（全匹配语义），{@code attributeRelease} / {@code allowedProxies}
 * 以 JSON 文本原样存于 MySQL JSON 列。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_cas_service")
public class CasServiceRecord {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    private String name;

    /** 允许的 service URL 正则，Pattern.matches 全匹配语义 */
    private String serviceUrlPattern;

    /** 1.0 / 2.0 / 3.0 */
    private String protocolVersion;

    /** 单点登出回调地址（back-channel） */
    private String logoutUrl;

    /** 允许释放的属性白名单 JSON */
    private String attributeRelease;

    /** 允许的 pgtUrl 白名单 JSON */
    private String allowedProxies;

    /**
     * 是否对断言签名：0/1。
     *
     * <p>CAS 1.0/2.0/3.0 协议没有为校验响应定义签名机制，本版本禁止置 1
     * （见 {@code CasServiceRegistry.rejectUnsupportedSigning}）。列保留只为兼容历史数据：
     * 协议侧读到 1 时只在审计详情里留痕，不会产生任何签名。</p>
     */
    private Integer signAssertion;

    /** ACTIVE / DISABLED */
    private String status;

    private LocalDateTime createdAt;

    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;
}
