package com.nexusiam.governance.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serializable;

/**
 * 只读名称解析结果。治理模块需要在审查快照里回填用户/组/组织/应用/角色的展示名，
 * 用一个极小的投影对象批量取回，避免 N+1 查询。
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "ID → 展示名")
public class GovNameRef implements Serializable {

    private Long id;

    private String name;
}
