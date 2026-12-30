package com.nexusiam.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
@Schema(description = "批量导入结果")
public class ImportResult {

    @Schema(description = "总行数")
    private int total;

    @Schema(description = "新建数")
    private int created;

    @Schema(description = "更新数")
    private int updated;

    @Schema(description = "失败数")
    private int failed;

    @Schema(description = "失败明细，格式：第N行: 原因")
    private List<String> errors = new ArrayList<>();

    public void addError(int rowNum, String message) {
        failed++;
        if (errors.size() < 100) {
            errors.add("第" + rowNum + "行: " + message);
        }
    }
}
