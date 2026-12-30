package com.nexusiam.sync.outbound;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 一条待推送到外部数据库的记录。
 *
 * <p>与 {@link com.nexusiam.sync.connector.OutboundUser} 的区别在于取值口径：{@code OutboundUser}
 * 是一个有固定字段的 DTO，五个连接器（DATABASE / SCIM / 企业微信 / 飞书 / 钉钉）各自把它翻译成
 * 自己协议的形状；本记录携带的是一张<b>已经算好值的字段表</b>，字段名取自
 * {@link OutboundFields} 里对应对象类型的词表。之所以要这一层，是因为出站的对象类型从一种
 * 变成了六种，给每一种都写一个 DTO 加一套 {@code valueOf} 分支，等于把同一件事复制六遍。</p>
 *
 * <p>值在装配时就算好，而不是在连接器里按字段名 switch：连接器因此不需要认识
 * {@code nxi_role} 与 {@code nxi_permission} 的实体，新增一类对象只改装配侧，
 * 写库那一侧一行都不用动。</p>
 *
 * @param objectType {@code SyncConstants.OBJECT_*} 之一，决定用哪一份推送配置与哪一份字段词表
 * @param values     IAM 字段名 → 值。<b>允许 null 值</b>：「这一列推空」与「这一列不推」是两件事，
 *                   前者要绑定 SQL NULL，后者是映射里根本没有这个字段
 */
public record OutboundObject(String objectType, Map<String, Object> values) {

    public OutboundObject {
        if (objectType == null || objectType.isBlank()) {
            throw new IllegalArgumentException("objectType 不能为空");
        }
        // 刻意不用 Map.copyOf：它拒绝 null 值，而「orgExternalIds 为空时推 NULL」是既有行为
        // （DatabasePushPlan.joined 返回 null），换成 copyOf 会让一个空组织列表变成启动期异常
        values = values == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(values));
    }

    /** 取一个字段的值；字段不在词表里或装配时没算出来都返回 null，由计划层决定推 NULL 还是拒绝。 */
    public Object value(String field) {
        return values.get(field);
    }
}
