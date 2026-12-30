package com.nexusiam.session.impl.entity;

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
 * 会话超时与并发策略。scope_type=TENANT 时 scope_id 为空，
 * APP/ROLE 时 scope_id 分别指向 nxi_app.id / nxi_role.id。
 *
 * <p>{@code scopeId} 标注 {@code updateStrategy = ALWAYS}：全局配置为 {@code update-strategy: not_null}，
 * {@code updateById} 会跳过值为 null 的列，而 {@code SessionPolicyService.validate}
 * 用 null 表达「该策略改为租户级，作用域对象需清空」。不标 ALWAYS 时，
 * 把一条 APP 级策略改成 TENANT 级会返回成功响应，库里却留下一条
 * {@code scope_type='TENANT'} 而 {@code scope_id} 仍指向旧应用的脏行，
 * 界面「作用域」列会同时显示两种互相矛盾的信息。</p>
 */
@Data
@TableName("nxi_session_policy")
public class SessionPolicyEntity implements Serializable {

    public static final String SCOPE_TENANT = "TENANT";
    public static final String SCOPE_APP = "APP";
    public static final String SCOPE_ROLE = "ROLE";
    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";

    @TableId(type = IdType.AUTO)
    private Long id;
    private Long tenantId;
    private String name;
    private String scopeType;
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private Long scopeId;
    private Integer absoluteTimeoutMinutes;
    private Integer idleTimeoutMinutes;
    private Integer maxConcurrentSessions;
    private String concurrentStrategy;
    private Integer rememberMeDays;
    private Integer hijackDetection;
    private Integer sloEnabled;
    private String sloMode;
    /**
     * TENANT 作用域的默认策略标记，同租户内至多一条（由 {@code uk_session_default} 在库层保证）。
     * APP/ROLE 档按 {@code scopeId} 精确命中，不会有这一位。
     */
    private Integer isDefault;
    private String status;
    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;
    @TableLogic
    private Integer deleted;
}
