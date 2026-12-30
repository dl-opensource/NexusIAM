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
 * 协议转换网关规则 nxi_protocol_bridge。
 *
 * <p>下游应用只认某一种协议（例如 CAS），而实际身份来自另一种协议的上游身份源
 * （例如 OIDC）。运行时按 {@code claimMapping} 把上游 claim 改名为下游期望的属性名。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@TableName("nxi_protocol_bridge")
public class ProtocolBridgeRecord {

    @TableId(value = "id", type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    private String name;

    /** 下游应用（目标协议） */
    private Long appId;

    /** 上游身份源（源协议），对应 nxi_upstream_idp.id */
    private Long upstreamIdpId;

    /** CAS / SAML2 / OIDC / JWT */
    private String downstreamProtocol;

    /** OIDC / SAML / CAS / LDAP ... */
    private String upstreamProtocol;

    /** 下游属性名 -> 上游 claim 名（或候选 claim 列表），JSON 原样存取 */
    private String claimMapping;

    /** ACTIVE / DISABLED */
    private String status;

    private LocalDateTime createdAt;

    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;
}
