package com.nexusiam.common.api;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

@Data
@Schema(description = "分页查询参数")
public class PageQuery {

    @Schema(description = "页码，从 1 开始", defaultValue = "1")
    private long pageNum = 1;

    @Schema(description = "每页条数", defaultValue = "20")
    private long pageSize = 20;

    @Schema(description = "关键字模糊搜索")
    private String keyword;

    @Schema(description = "排序字段，下划线命名")
    private String sortBy;

    @Schema(description = "是否升序", defaultValue = "false")
    private boolean asc = false;

    public long getPageNum() {
        return pageNum < 1 ? 1 : pageNum;
    }

    public long getPageSize() {
        if (pageSize < 1) {
            return 20;
        }
        return Math.min(pageSize, 500);
    }

    public String getKeyword() {
        return keyword == null || keyword.isBlank() ? null : keyword.trim();
    }
}
