package com.nexusiam.sdk.model;

import java.util.List;
import java.util.function.Function;

/**
 * 分页结果。
 *
 * @param records  当前页记录，服务端保证非 null
 * @param total    符合条件的总数
 * @param pageNum  当前页码，从 1 开始
 * @param pageSize 每页条数
 * @param pages    总页数
 */
public record PageResult<T>(List<T> records, long total, long pageNum, long pageSize, long pages) {

    public PageResult {
        records = records == null ? List.of() : List.copyOf(records);
    }

    public boolean isEmpty() {
        return records.isEmpty();
    }

    public int size() {
        return records.size();
    }

    /** 将每条记录转换为另一种表示，用于调用方自身的 DTO 收敛。 */
    public <R> PageResult<R> map(Function<? super T, ? extends R> mapper) {
        List<R> mapped = records.stream().<R>map(mapper).toList();
        return new PageResult<>(mapped, total, pageNum, pageSize, pages);
    }
}
