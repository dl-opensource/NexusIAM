package com.nexusiam.governance.support;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 治理模块对外发出的通知内容。
 *
 * <p>一个对象同时供两条链路使用：站内信直接用 {@code title/body/level/linkUrl} 落库（不依赖模板，
 * 保证审批通知不会因模板缺失而无法发出），邮件 / Webhook 则按 {@code scene} 选择内置模板
 * 并把 {@code variables} 交给模板渲染。</p>
 */
@Data
@Builder
@Schema(description = "治理通知内容")
public class GovNotice {

    /** NOTIFY / ACCESS_REVIEW / PERMISSION_CHANGE，决定使用哪套内置模板 */
    private String scene;

    /** 站内信标题，同时作为 NOTIFY 模板的 title 变量 */
    private String title;

    /** 站内信正文，同时作为 NOTIFY 模板的 body 变量 */
    private String body;

    /** INFO/SUCCESS/WARN/ERROR，取值必须在 InboxService.LEVELS 之内 */
    private String level;

    /** 站内信跳转链接（控制台相对路径） */
    private String linkUrl;

    /** 业务类型，写入站内信 biz_type，便于前端按业务归并 */
    private String bizType;

    /** 业务主键，写入站内信 biz_id */
    private String bizId;

    /** 收件人展示名，作为模板的 username 变量 */
    private String recipientName;

    /** 场景专有变量，如 reviewName / deadline / changeSummary / operator */
    @Builder.Default
    private Map<String, Object> variables = new LinkedHashMap<>();

    /**
     * 合并出交给模板渲染的完整变量表。
     *
     * <p>{@code reviewUrl} 与 {@code changeSummary} 是别名而不是新信息：复审邮件模板的按钮读
     * {@code reviewUrl}，权限变更邮件模板的详情块读 {@code changeSummary}，而调用方手里只有
     * {@code linkUrl} 和 {@code body}。{@code PlaceholderResolver} 对未知变量是**原样保留**的，
     * 不补这两个键，收件人拿到的邮件里就会出现字面量 {@code {{reviewUrl}}} 死链和一个空的详情块。</p>
     *
     * <p>先放别名、后 {@code putAll(variables)}：调用方显式给了更准确的值时以它为准。</p>
     */
    public Map<String, Object> templateVariables() {
        Map<String, Object> all = new LinkedHashMap<>();
        all.put("title", title);
        all.put("body", body);
        all.put("actionUrl", linkUrl);
        all.put("actionText", "前往处理");
        all.put("username", recipientName);
        all.put("consoleUrl", linkUrl);
        all.put("reviewUrl", linkUrl);
        all.put("changeSummary", body);
        if (variables != null) {
            all.putAll(variables);
        }
        return all;
    }
}
