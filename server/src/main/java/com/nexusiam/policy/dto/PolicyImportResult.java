package com.nexusiam.policy.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

@Data
@Schema(description = "策略批量导入结果")
public class PolicyImportResult implements Serializable {

    @Schema(description = "包内策略总数")
    private int total;

    @Schema(description = "新建条数")
    private int created;

    @Schema(description = "覆盖更新条数")
    private int updated;

    @Schema(description = "跳过条数（已存在且未开启覆盖）")
    private int skipped;

    @Schema(description = "失败明细")
    private List<String> failures = new ArrayList<>();

    @Schema(description = "成功导入的策略编码")
    private List<String> codes = new ArrayList<>();
}
