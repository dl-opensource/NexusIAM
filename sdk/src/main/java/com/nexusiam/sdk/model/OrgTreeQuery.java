package com.nexusiam.sdk.model;

/**
 * 组织树查询参数。
 *
 * <p>{@code rootId} 不传表示从租户根节点开始；{@code keyword} 用于按名称或编码过滤。</p>
 */
public class OrgTreeQuery {

    private Long rootId;
    private String keyword;

    public Long getRootId() {
        return rootId;
    }

    public OrgTreeQuery setRootId(Long rootId) {
        this.rootId = rootId;
        return this;
    }

    public String getKeyword() {
        return keyword;
    }

    public OrgTreeQuery setKeyword(String keyword) {
        this.keyword = keyword;
        return this;
    }
}
