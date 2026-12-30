package com.nexusiam.sync.mapping;

import com.nexusiam.sync.connector.SourceUser;
import lombok.Builder;
import lombok.Data;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 字段映射结果。SyncEngine 据此构建 UserUpsertRequest。
 *
 * <p>未出现在映射中的 IAM 字段保持 null，但 null 有两种截然相反的含义，必须靠
 * {@link #mappedTargets} 区分：</p>
 * <ul>
 *   <li><b>映射规则声明了该字段，而源值是空的</b> —— 源系统表示该值已不存在，本地列要清空。
 *       典型场景是员工更换手机号、AD 里删除了 telephoneNumber；不同步即意味着 NexusIAM
 *       永久保留一个已不属于本人的号码，而找回口令与登录验证码会继续发到该号码。</li>
 *   <li><b>映射规则未声明该字段</b>：源系统对它没有任何表态，本地值必须原样保留。</li>
 * </ul>
 *
 * <p>仅声明「由写入口决定是保留原值还是清空」不足以区分两者：写入口
 * （{@code UserService.updateFromSource}）在两种情况下一律选择保留，第一种含义因此丢失；
 * 再叠加 MyBatis-Plus 全局的 NOT_NULL 更新策略（写 null 等于不写），清空在整条链路上
 * 无法发生。因此由 {@code mappedTargets} 把「规则已声明该字段」显式传递下去。</p>
 */
@Data
@Builder
public class MappedUser {

    private String externalId;
    /**
     * 目标 {@code nxi_user.uuid}。<b>仅在新建用户时写入</b>，已存在的用户不会被改写
     * （{@code UserService.updateFromSource} 刻意没有这一支）。
     *
     * <p>值只有在管理员<b>显式</b>把源侧某一列映射到 {@code uuid} 时才非空——DATABASE 走
     * {@code config.objects.USER.columnMapping}，其余连接器走 {@code fieldMapping} 规则。
     * 没映射时连接器的归一化结果里就是 null，{@code createFromSource} 会保留本系统自己生成的那个。
     * 「上游能否指定本站的对外主体标识」因此始终取决于显式配置，而不是连接器的实现细节。</p>
     */
    private String uuid;
    private String username;
    private String email;
    private String mobile;
    private String nickname;
    private String displayName;
    private String realName;
    private String employeeNo;
    private String jobTitle;
    private LocalDate hireDate;
    private String status;
    private String userType;
    private String locale;
    private String avatar;
    private List<String> orgExternalIds;
    private List<String> groupExternalIds;
    /** 落到 nxi_user.attributes 的扩展字段 */
    private Map<String, Object> attributes;
    /** 命中的映射规则数，用于诊断"映射是否生效" */
    private int mappedFieldCount;
    /**
     * 本轮映射规则<b>声明过</b>的目标字段名，取值与 {@link FieldMapper#SUPPORTED_TARGETS} 同一套字面量，
     * {@code attributes.xxx} 一律归一成 {@code attributes}。
     *
     * <p>与 {@link #mappedFieldCount} 的区别是刻意的：计数只统计「确实取到值并写入」的规则，
     * 而这里统计的是「规则已声明该字段」——源值为空时计数不加、名字仍然进集合，
     * 因为「已声明但值为空」正是要清空本地列的情形。</p>
     *
     * <p>为 null 或空表示本轮没有任何映射规则（走的是连接器归一化字段兜底），
     * 此时无法判断连接器是「未取这一列」还是「取到了空值」，写入口一律按「未声明」处理、不清空。</p>
     */
    private Set<String> mappedTargets;

    public List<String> safeOrgExternalIds() {
        return orgExternalIds == null ? new ArrayList<>() : orgExternalIds;
    }

    public List<String> safeGroupExternalIds() {
        return groupExternalIds == null ? new ArrayList<>() : groupExternalIds;
    }

    public Map<String, Object> safeAttributes() {
        return attributes == null ? new LinkedHashMap<>() : attributes;
    }

    public Set<String> safeMappedTargets() {
        return mappedTargets == null ? Collections.emptySet() : mappedTargets;
    }

    /** 无映射规则时的兜底：直接采用连接器归一化后的字段。 */
    public static MappedUser fromSource(SourceUser user) {
        return MappedUser.builder()
                .externalId(user.getExternalId())
                .uuid(user.getUuid())
                .username(user.getUsername())
                .email(user.getEmail())
                .mobile(user.getMobile())
                .nickname(user.getNickname())
                .displayName(user.getDisplayName())
                .realName(user.getRealName())
                .employeeNo(user.getEmployeeNo())
                .jobTitle(user.getJobTitle())
                .hireDate(parseDate(user.getHireDate(), null))
                .status(user.getStatus())
                .avatar(user.getAvatar())
                .orgExternalIds(new ArrayList<>(user.safeOrgExternalIds()))
                .groupExternalIds(new ArrayList<>(user.safeGroupExternalIds()))
                .attributes(new LinkedHashMap<>())
                .build();
    }

    static LocalDate parseDate(String value, String pattern) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String text = value.trim();
        if (pattern != null && !pattern.isBlank()) {
            try {
                return LocalDate.parse(text, java.time.format.DateTimeFormatter.ofPattern(pattern));
            } catch (RuntimeException e) {
                return null;
            }
        }
        try {
            return LocalDate.parse(text);
        } catch (RuntimeException ignored) {
            // 继续尝试常见的非 ISO 格式
        }
        for (String candidate : List.of("yyyy/MM/dd", "yyyy-MM-dd HH:mm:ss", "yyyyMMdd", "yyyy/MM/dd HH:mm:ss")) {
            try {
                return LocalDate.parse(text, java.time.format.DateTimeFormatter.ofPattern(candidate));
            } catch (RuntimeException ignored) {
                // 尝试下一个格式
            }
        }
        try {
            return java.time.Instant.ofEpochMilli(Long.parseLong(text))
                    .atZone(java.time.ZoneId.systemDefault()).toLocalDate();
        } catch (RuntimeException ignored) {
            return null;
        }
    }
}
