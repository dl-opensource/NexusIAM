package com.nexusiam.sync.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Pattern;
import lombok.Data;

import java.util.Map;

/**
 * 连接测试请求：既可以测已保存的身份源（只传 {@code id}），
 * 也可以在保存前测一份还没落库的配置（传 {@code type} + {@code config}）。
 *
 * <p>两种用法都最终走 {@code IdentitySourceConnector.testConnection}，
 * 因此「测试通过」与「同步能连上」是同一套连接逻辑，不会出现测试通过而同步失败的情况。</p>
 */
@Data
@Schema(description = "身份源连接测试请求")
public class IdentitySourceTestRequest {

    @Schema(description = "已保存身份源的 ID；给了它就直接用库里的配置（凭据自动解密），type/config 可省略")
    private Long id;

    @Pattern(regexp = "LDAP|AD|DINGTALK|FEISHU|WECOM|SCIM|CSV|DATABASE",
            message = "身份源类型只允许 LDAP/AD/DINGTALK/FEISHU/WECOM/SCIM/CSV/DATABASE")
    @Schema(description = "未落库配置的类型；与 id 二选一", example = "LDAP")
    private String type;

    @Schema(description = "未落库的连接配置，凭据可传明文（仅在内存中使用，不落库、不写日志、不返回）")
    private Map<String, Object> config;

    @Schema(description = "未落库的字段映射，仅用于校验映射规则是否可解析")
    private Map<String, Object> fieldMapping;

    @Schema(description = "可选：与已保存身份源的配置做合并测试。"
            + "config 中回传 ****** 的凭据键会用该身份源库里已存的密文补齐，方便只改地址不改口令地重测",
            example = "12")
    private Long mergeWithId;
}
