package com.nexusiam.identity.spi;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 身份写入口。身份源同步、审批流授权、访问审查撤销、SCIM 供给等
 * 跨模块写操作统一经由此端口，保证用户生命周期与审计一致性。
 */
public interface UserWritePort {

    /**
     * {@code nxi_user_org.origin} 的人工维护域，也是该列的数据库默认值。词表放在端口上而不是某个
     * Service 里：控制台 / 同步链路 / 上游登录三家写入方都只依赖本端口，不各自拼字符串。
     */
    String ORIGIN_MANUAL = "MANUAL";

    /**
     * 身份源同步链路的归属域，带上来源 ID。按源细分而不只用一个 {@code SYNC}：一个租户可能同时接
     * 多个身份源，A 源把人移出部门时不应删掉 B 源建立的同一条归属。
     */
    static String originOfSource(Long idSourceId) {
        return idSourceId == null ? ORIGIN_MANUAL : "SYNC:" + idSourceId;
    }

    /** 上游 IdP 登录时自动落组织所写的归属域。 */
    static String originOfFederation(Long idpId) {
        return idpId == null ? ORIGIN_MANUAL : "FEDERATION:" + idpId;
    }

    Long createOrUpdateUser(UserUpsertRequest request);

    void changeStatus(Long tenantId, Long userId, String status, String reason, String operator);

    void softDelete(Long tenantId, Long userId, String reason, String operator);

    void resetPassword(Long tenantId, Long userId, String rawPassword, boolean mustChange, String operator);

    void bindToOrg(Long tenantId, Long userId, Long orgId, boolean primary);

    /**
     * 全量覆盖一个用户的多组织归属与主组织，<b>不修改用户其余任何列</b>。供身份源只勾选 USER_ORG
     * 的情形使用：只改写归属关系，不创建账号、不改资料。{@code orgIds} 为空时不得以空集执行清空
     * （会将用户从所有部门移除），调用方须保证非空时才调用。
     *
     * <p>{@code origin} 决定改写范围：非空时<b>只在该来源域内覆盖</b>（删该域旧行、写该域新行），
     * 其余来源的归属原样保留；为空时是全域覆盖，即控制台手工维护的语义。自动写入方（同步、
     * 上游登录）必须传自己的域标识，否则会删掉不属于它的数据。</p>
     *
     * @return 归属是否发生变化。调用方据此决定是否发出 {@code user.updated}：只勾选 USER_ORG
     *         的同步轮次中多数用户的部门未变化，无条件发出事件会使每轮同步向下游推送一次全量
     */
    boolean bindOrgs(Long tenantId, Long userId, java.util.Collection<Long> orgIds, Long primaryOrgId, String origin);

    Long createOrUpdateOrg(OrgUpsertRequest request);

    /**
     * 租户根组织的 ID（{@code parent_id = 0} 的那一条），不存在时返回 {@code null}。与
     * {@link #createOrUpdateOrg} 同处本端口。同步链路以其为默认父级：源系统中没有上级的组织须挂到
     * 根组织下，传 {@code null} 父级会落为 {@code parent_id = 0}，多出一个与根组织平级的顶级组织。
     */
    Long findRootOrgId(Long tenantId);

    /**
     * 全量同步收尾的「源侧已消失」检测（只针对组织）：本源落地过而本轮未出现的组织，
     * 在 {@code nxi_org.extra} 上写入 {@code missingInSource} 标记，并尽可能停用。
     *
     * <p><b>不做物理删除</b>：组织可能仍有本地下级组织或在职成员，{@code OrgService.delete} 同样
     * 拒绝这两种情况。处置只有两种：</p>
     * <ul>
     *   <li>无在用下级组织且无在职成员 —— 停用（{@code status = DISABLED}），此后不会被上游登录的
     *       组织落地接收（{@code findIdByExternal} 只接受 ACTIVE）；</li>
     *   <li>仍有在用下级组织或在职成员 —— <b>仅标记不停用</b>，调用方写一条 SKIP 明细待人工迁移；
     *       整棵子树被上游删除时，深到浅的顺序使子组织先停用、父组织随后满足条件。</li>
     * </ul>
     *
     * <p>已标记且已停用的组织不重复返回，避免每轮全量产生大量旧记录；仍被下级组织或在职成员阻止的
     * 组织每轮返回一次，需要人工介入的情形必须持续可见。</p>
     *
     * @param seenExternalIds 本轮源侧出现过的组织 externalId（调用方保证非空，读空不等于全部消失）
     * @param protectedOrgId  不允许停用的组织（同步的落地组织），仅标记
     * @param operator        操作人，写入 updated_by 与审计
     * @return 各类处置结果，供调用方写同步明细与计数；没有任何变化时返回空列表
     */
    List<OrgMissingOutcome> sweepMissingOrgs(Long tenantId, Long idSourceId, java.util.Set<String> seenExternalIds,
                                             Long protectedOrgId, String operator);

    /**
     * 一个「源侧已不存在」的组织的处置结果。{@code disabled = false} 不是失败，而是仍需人工确认，
     * 原因见 {@link #reason}（还有多少在用下级组织、多少在职成员）。
     */
    record OrgMissingOutcome(Long orgId, String externalId, String name, boolean disabled,
                             int activeChildren, int activeMembers, String reason) {
    }

    /** 按同步来源标记用户为"源系统已不存在"，由调用方决定禁用或删除。 */
    void markMissingInSource(Long tenantId, Long userId, Long idSourceId);

    @Data
    @Builder
    class UserUpsertRequest {
        private Long tenantId;
        private String username;
        private String email;
        private String mobile;
        private String nickname;
        private String displayName;
        private String realName;
        /**
         * 头像地址。{@code avatar} 是 {@code FieldMapper.SUPPORTED_TARGETS} 里的合法映射目标，
         * 写入口必须有这个字段，否则值只落进 {@code nxi_user_link.avatar}，{@code nxi_user.avatar} 为空。
         */
        private String avatar;
        private String employeeNo;
        private String jobTitle;
        private LocalDate hireDate;
        private Long primaryOrgId;
        private List<Long> orgIds;
        private String status;
        private String userType;
        private String locale;
        private String rawPassword;
        private Map<String, Object> attributes;
        private Long idSourceId;
        private String externalId;
        /**
         * 本轮写入的组织归属归到哪个来源域（{@code nxi_user_org.origin}）。为 null 按控制台的
         * 「手工全量覆盖」处理；身份源同步传 {@link #originOfSource(Long)}，上游登录传
         * {@link #originOfFederation(Long)}，不传的那一方会整批删掉对方写的归属。
         */
        private String membershipOrigin;
        /**
         * 上游系统已有的对外主体标识，用于迁移场景承接。
         *
         * <p><b>硬规则：只在创建用户时写入，已存在的用户绝不改写。</b>因此它刻意不进
         * {@code UserService.MERGE_FIELDS}，{@code updateFromSource} 里也没有对应分支，加上去即缺陷。
         * uuid 是跨系统关联的锚点，也是 OIDC {@code sub} 在 UUID 档下的取值；被一轮同步改写会把该
         * 用户的历史数据、令牌台账与接入方本地账号整体搬到另一个标识上，而接入方仍持旧值。
         * {@code SyncTargetFieldProvider} 对 {@code externalId} 有同源约束，uuid 后果更重。</p>
         *
         * <p>为 null 表示本轮不承接上游标识，保留 {@code UserService.create} 生成的那个。</p>
         */
        private String uuid;
        private String operator;
        /** 同步冲突策略：SOURCE_WINS 覆盖所有字段，FIELD_MERGE 只覆盖 mergeFields 中列出的字段 */
        private String conflictStrategy;
        private List<String> mergeFields;
        /**
         * 调用方本轮<b>明确声明过</b>的字段名，取值与 {@code FieldMapper.SUPPORTED_TARGETS} 同一套
         * 字面量。用于区分两种都表现为 {@code null} 而处置相反的情况：
         * <ul>
         *   <li><b>源侧该值为空</b>（名称在集合中）—— 清空本地列。保留已不属于本人的手机号会使
         *       找回口令与登录验证码继续发往该号码。</li>
         *   <li><b>源侧未提供该字段</b>（名称不在集合中）—— 本地值原样保留。</li>
         * </ul>
         *
         * <p>MyBatis-Plus 全局 NOT_NULL 更新策略会忽略写 {@code null}，清空必须由
         * {@code UserService.updateFromSource} 中显式 {@code SET ... = NULL} 的 UpdateWrapper 完成，
         * 本集合是其唯一判据。为 null 或空表示不提供该区分，一律按未提供处理、绝不清空：
         * 上游 IdP 的 JIT 属性刷新属于该情形，断言中缺少一个 claim 不足以判定用户没有该值，
         * 不得据其覆盖本地已验证的联系方式。</p>
         */
        private Set<String> governedFields;
        /** 已存在用户的 ID；为空时按 username/email/mobile 匹配 */
        private Long existingUserId;
    }

    @Data
    @Builder
    class OrgUpsertRequest {
        private Long tenantId;
        private String code;
        private String name;
        private Long parentId;
        private String type;
        private Integer sortNo;
        private Long leaderUserId;
        private String phone;
        private String email;
        private Long idSourceId;
        private String externalId;
        private String operator;
        private Long existingOrgId;
    }
}
