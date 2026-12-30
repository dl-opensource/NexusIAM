package com.nexusiam.sdk.model;

/**
 * 分页 + 关键字 + 排序的公共查询参数。
 *
 * <p>服务端在 getter 中做边界收敛（页码至少 1、每页最多 500），因此此处不重复校验，
 * 仅在构造时提供默认值。越界值由服务端纠正，SDK 不做静默改写：
 * 调用方传入 1000 而仅获得 500 条时，可从服务端响应中识别该收敛。</p>
 */
public class PageQuery {

    private Integer pageNum = 1;
    private Integer pageSize = 20;
    private String keyword;
    private String sortBy;
    private Boolean asc;

    public Integer getPageNum() {
        return pageNum;
    }

    public PageQuery setPageNum(Integer pageNum) {
        this.pageNum = pageNum;
        return this;
    }

    public Integer getPageSize() {
        return pageSize;
    }

    public PageQuery setPageSize(Integer pageSize) {
        this.pageSize = pageSize;
        return this;
    }

    public String getKeyword() {
        return keyword;
    }

    public PageQuery setKeyword(String keyword) {
        this.keyword = keyword;
        return this;
    }

    public String getSortBy() {
        return sortBy;
    }

    public PageQuery setSortBy(String sortBy) {
        this.sortBy = sortBy;
        return this;
    }

    public Boolean getAsc() {
        return asc;
    }

    public PageQuery setAsc(Boolean asc) {
        this.asc = asc;
        return this;
    }
}
