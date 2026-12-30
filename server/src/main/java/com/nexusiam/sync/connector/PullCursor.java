package com.nexusiam.sync.connector;

import lombok.Data;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 拉取游标。承载分页 cookie / 页码 / 水位，连接器在多轮分页之间读写它。
 */
@Data
public class PullCursor {

    /** 服务端返回的不透明分页标记（钉钉 next_cursor、飞书 page_token、AD cookie 等） */
    private String cookie;
    private long pageNum;
    private int pageSize;
    private boolean hasMore;
    /** 本轮已推进到的增量水位 */
    private String watermark;
    /** 连接器私有的中间状态 */
    private Map<String, Object> state = new LinkedHashMap<>();

    public static PullCursor first(int pageSize) {
        PullCursor cursor = new PullCursor();
        cursor.setPageNum(1);
        cursor.setPageSize(pageSize <= 0 ? 100 : pageSize);
        cursor.setHasMore(true);
        return cursor;
    }

    public PullCursor next(String cookie) {
        this.cookie = cookie;
        this.pageNum = this.pageNum + 1;
        this.hasMore = cookie != null && !cookie.isBlank();
        return this;
    }

    public PullCursor copy() {
        PullCursor other = new PullCursor();
        other.cookie = this.cookie;
        other.pageNum = this.pageNum;
        other.pageSize = this.pageSize;
        other.hasMore = this.hasMore;
        other.watermark = this.watermark;
        other.state = new LinkedHashMap<>(this.state);
        return other;
    }
}
