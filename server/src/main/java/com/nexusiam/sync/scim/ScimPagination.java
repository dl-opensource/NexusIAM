package com.nexusiam.sync.scim;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.mapper.BaseMapper;

import java.util.List;

/**
 * SCIM 分页（RFC 7644 §3.4.2.4）。
 *
 * <p>{@code startIndex} 是 1-based 的「结果项偏移」而非页号，MyBatis-Plus 的 {@code Page}
 * 只能按 {@code (current-1)*size} 计算偏移，无法表达任意 {@code startIndex}，因此这里改用
 * 显式 {@code LIMIT/OFFSET}。{@code count} 与 {@code startIndex} 都已在上游被解析成受控整数，
 * 直接拼进 {@code last()} 不存在注入风险。</p>
 *
 * <p>调用顺序很关键：必须先 {@code selectCount}（此时 wrapper 尚无 ORDER BY），再 {@link #slice}。
 * 否则 {@code SELECT COUNT(*) ... ORDER BY <非聚合列>} 在 MySQL {@code ONLY_FULL_GROUP_BY}
 * 下会直接报错。</p>
 */
final class ScimPagination {

    private ScimPagination() {
    }

    /** 在已构造好（且尚未 count）的 wrapper 上追加 {@code LIMIT/OFFSET} 并取回当前页数据。 */
    static <T> List<T> slice(BaseMapper<T> mapper, LambdaQueryWrapper<T> wrapper, int startIndex, int count) {
        if (count <= 0) {
            return List.of();
        }
        long offset = Math.max(0L, (long) startIndex - 1L);
        wrapper.last("LIMIT " + count + " OFFSET " + offset);
        List<T> rows = mapper.selectList(wrapper);
        return rows == null ? List.of() : rows;
    }
}
