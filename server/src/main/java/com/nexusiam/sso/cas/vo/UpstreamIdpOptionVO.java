package com.nexusiam.sso.cas.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * 上游身份源下拉选项。数据直接由 JdbcTemplate 读取 nxi_upstream_idp，
 * 避免与身份联邦模块的 Entity/Mapper 简单类名冲突。
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "上游身份源选项")
public class UpstreamIdpOptionVO {

    private Long id;
    private String code;
    private String name;
    private String type;
    private String status;
}
