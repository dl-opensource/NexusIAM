package com.nexusiam.brand.impl;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * 草稿合并：把「一次表单提交」并到「当前最新状态」上，产出新的草稿快照。
 *
 * <p>品牌与登录页两条草稿链路共用此语义，避免各自实现 {@code if (v != null) merged.put(k, v)}。
 * 清空的表达方式是该逻辑的关键：处理错误会导致提交后状态不变。</p>
 *
 * <p>三种取值各有各的含义：</p>
 * <ul>
 *   <li>{@code null}（请求里没有这个键）—— <b>保持原值</b>。只改一项的调用方靠它，
 *       也是文本字段之外所有字段的默认档；</li>
 *   <li>其它任意值 —— <b>覆盖</b>。文本字段要清空就提交空串，走的是这一条；</li>
 *   <li>{@link #CLEAR_SENTINEL}，且该键在 {@code assetSlots} 里 —— <b>解绑这一张图</b>，
 *       把这个键从快照里删掉。</li>
 * </ul>
 *
 * <p><b>为什么要那个哨兵值。</b>资源 ID 是数值列，没有「空串」这种表达方式，
 * 而界面上的「清除」按钮只能把表单值置成 {@code null} —— 落到第一条，被当成「这次没带」，
 * 草稿里仍是旧资产 ID，发布之后图还在。这就是「点清除 logo 没有生效」的成因：
 * 不是前端没清，是清位在协议里根本没有表达。</p>
 *
 * <p>用 {@code 0} 表达「无」在本仓是既有惯例，不是新发明的暗号：{@code nxi_app} 的
 * {@code app_id = 0} 指 IAM 平台自身，{@code nxi_org.parent_id = 0} 指根组织，
 * {@code tenant_id = 0} 指平台级。资产主键是自增 {@code BIGINT UNSIGNED}，从 1 起，
 * 所以 0 不可能是一个真实资源，拿来当「没有」是安全的。</p>
 */
final class SnapshotMerge {

    /** 资源位的「解绑」哨兵值。含义见类注释第三条。 */
    static final long CLEAR_SENTINEL = 0L;

    private SnapshotMerge() {
    }

    /**
     * 合并出一份新快照。
     *
     * @param base       当前最新状态（最新草稿，没有草稿时是已发布配置的快照），不会被改动
     * @param patch      请求体转成的 map；{@code null} 值按「没带」处理
     * @param assetSlots 允许用 {@link #CLEAR_SENTINEL} 解绑的键；不在名单里的键遇到 0
     *                   就按普通值覆盖，因为对非资源列而言 0 是有意义的取值
     * @return 新的 LinkedHashMap（保持插入顺序，便于版本 diff 稳定可读）
     */
    static Map<String, Object> apply(Map<String, Object> base, Map<String, Object> patch, Set<String> assetSlots) {
        Map<String, Object> merged = new LinkedHashMap<>(base == null ? Map.of() : base);
        if (patch == null) {
            return merged;
        }
        patch.forEach((key, value) -> {
            if (value == null) {
                return;
            }
            if (assetSlots.contains(key) && isClearSentinel(value)) {
                merged.remove(key);
                return;
            }
            merged.put(key, value);
        });
        return merged;
    }

    /**
     * 是否是「解绑」哨兵。
     *
     * <p>只认数值 0：请求 DTO 的这些字段声明为 {@code Long}，Jackson 反序列化后原样落进 map，
     * 不存在「字符串 0」这条路。顺手把 {@code "0"} 也认下来的话，等于给一个永远不会出现的形态
     * 留分支，还会把「显式传了非法类型」这种本该暴露的问题变成静默生效。</p>
     */
    private static boolean isClearSentinel(Object value) {
        return value instanceof Number number && number.longValue() == CLEAR_SENTINEL;
    }
}
