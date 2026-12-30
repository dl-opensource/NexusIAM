package com.nexusiam.sync.connector;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 反向推送（双向同步）时下发给源系统的用户载荷。
 *
 * <p>两个构造器注解是重试台账要求的：{@code nxi_sync_push_delivery.request_body} 存的是本对象的
 * JSON 快照，重推时用 Jackson 反序列化回来。只有 {@code @Builder} 时 Lombok 只生成一个包级私有的
 * 全参构造器，Jackson 看不见它（既没有 {@code @JsonCreator}，也没有注册参数名模块），
 * {@code JsonUtils.parse} 会静默返回 null —— 表现为每一条重试都被判成「快照无法解析」而跳过。</p>
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class OutboundUser {

    private Long userId;
    /**
     * {@code nxi_user.uuid}，系统生成的对外主体标识。
     *
     * <p>与 {@link #userId} 一起构成 IAM 侧两个稳定引用：id 是本站数据库主键，
     * 推送后只用于让对方存一个回指；uuid 不随改名变化、跨租户不重复，更适合作对方的关联键。</p>
     */
    private String uuid;
    private String externalId;
    private String username;
    private String displayName;
    /** 昵称与真实姓名分别对应 {@code nxi_user.nickname} / {@code real_name}，
     *  与入站的 {@link SourceUser} 保持同一套字段，写回客户方 HR 表时无需把姓名都写进 displayName。 */
    private String nickname;
    private String realName;
    private String email;
    private String mobile;
    private String status;
    private String employeeNo;
    private String jobTitle;
    private String avatar;
    private Long primaryOrgId;
    private List<Long> orgIds;
    private List<String> orgExternalIds;
    private Map<String, Object> attributes;
    /** 触发本次推送的身份事件类型，便于连接器写入操作原因 */
    private String reason;

    public Map<String, Object> safeAttributes() {
        return attributes == null ? new LinkedHashMap<>() : attributes;
    }

    public List<String> safeOrgExternalIds() {
        return orgExternalIds == null ? List.of() : orgExternalIds;
    }
}
