package com.nexusiam.ueba.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.FieldStrategy;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 告警规则（{@code nxi_alert_rule}）。
 *
 * <p>规则与检测类型是一对一绑定：{@link #detectionType} 决定由哪个检测器执行，
 * 其余字段决定该检测器使用什么阈值、计算多长的窗口、判定为什么严重度、通知给谁、以及是否自动处置。
 * 阈值放在 {@link #threshold} 这个 JSON 列而不是拆成多列，是因为不同检测类型需要的参数完全不同
 * （暴力破解需要「失败次数」，频率偏离需要「σ 倍数」，不可能旅行需要「最小公里数」），
 * 拆列会使表里出现大量对多数规则无意义的 NULL 字段。</p>
 *
 * <p>{@code tenant_id = 0} 表示平台内置规则，由 {@code 09_seed_reference.sql} 播种。
 * 租户可以定义同 {@code code} 的规则来覆盖平台默认（包括用 {@code enabled = 0} 停用该规则），
 * 但不能修改或删除平台规则本身。</p>
 *
 * <p>下面标了 {@code updateStrategy = ALWAYS} 的六列都是「留空 = 清空」语义：
 * 全局配的是 {@code update-strategy: not_null}，{@code updateById} 会直接跳过值为 null 的列，
 * 而 {@code AlertRuleService.apply} 用 null 表达「管理员清空了该字段」。
 * 不标 ALWAYS 时，界面上删除全部收件人再保存会得到一次成功的响应，库里的旧值保持不变，
 * 规则继续按旧名单发告警，且没有任何位置能体现本次编辑未生效。</p>
 */
@Data
@TableName("nxi_alert_rule")
public class AlertRuleEntity implements Serializable {

    @TableId(type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 规则编码，租户内唯一（唯一键含 deleted，逻辑删除后可复用）。 */
    private String code;

    private String name;

    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private String description;

    /** UEBA / THRESHOLD / PATTERN / COMPLIANCE。 */
    private String category;

    /** 检测类型，取值见 {@code UebaConstants.DETECTION_TYPES}，决定由哪个检测器执行。 */
    private String detectionType;

    /**
     * 触发条件表达式。
     *
     * <p>保留给未来的表达式引擎；当前检测器不解释它，只把它原样展示给管理员，
     * 作为「这条规则想表达什么」的自然语言说明。真正生效的判据是 {@link #detectionType}
     * 加上 {@link #threshold}。</p>
     */
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private String conditionExpr;

    /** 阈值参数 JSON，键名见 {@code UebaConstants.TH_*}。 */
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private String threshold;

    /** 判定窗口（分钟）。 */
    private Integer windowMinutes;

    /** LOW / MEDIUM / HIGH / CRITICAL。 */
    private String severity;

    /** 通知渠道，逗号分隔：EMAIL/WEBHOOK/SMS/DINGTALK/FEISHU/WECOM/INBOX。 */
    private String channels;

    /** 指定收件人用户 ID，逗号分隔。 */
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private String notifyUserIds;

    /** 指定收件角色编码，逗号分隔；展开为该角色下的用户。 */
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private String notifyRoleCodes;

    /** WEBHOOK 渠道指向的订阅 ID；为空时走事件总线由订阅方自行匹配。 */
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private Long webhookId;

    /** NONE / TERMINATE_SESSION / REQUIRE_MFA / DISABLE_USER / BLOCK_IP。 */
    private String autoAction;

    /** 同源告警抑制窗口（分钟），按去重键计算。 */
    private Integer cooldownMinutes;

    /** 是否生成 AI 解释；关闭时 {@code nxi_alert.ai_explanation} 保持为空。 */
    private Integer aiExplainEnabled;

    private Integer enabled;

    /** ACTIVE / DISABLED。 */
    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableField(fill = FieldFill.INSERT)
    private String createdBy;

    @TableLogic
    private Integer deleted;
}
