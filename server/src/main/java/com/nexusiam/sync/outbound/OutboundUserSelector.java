package com.nexusiam.sync.outbound;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.SourceConfig;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.UserLinkEntity;
import com.nexusiam.sync.mapper.UserLinkMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 反向推送的范围解析：把 {@code reverse_push_config.scope} 翻译成一串用户 ID。
 *
 * <p>范围必须是显式配置项而不是「默认推全租户」：出站推送是往客户方的权威库里写行，
 * 范围一旦默认放大，即等于把整个租户的用户名、邮箱、手机号写进外部表。因此这里
 * 缺省取最窄的一档 {@link SyncConstants#PUSH_SCOPE_LINKED}——只推本源在
 * {@code nxi_user_link} 里有绑定的用户，即「本来就是从这个源同步进来的用户」。</p>
 *
 * <p>三档语义：</p>
 * <ul>
 *   <li>{@code LINKED}：本源有绑定的用户。这些用户在源侧一定有对应行，推送必然是 UPDATE；</li>
 *   <li>{@code ORG}：{@code nxi_id_source.target_org_id} 子树下的用户，用于「IAM 主数据写回
 *       某个业务部门的表」这类场景，会包含从未从本源同步进来的用户；</li>
 *   <li>{@code TENANT}：全租户用户，风险最高，管理员需明确选择。</li>
 * </ul>
 *
 * <p>与 {@code SyncEngine#handleDeletions} 一样分页取 ID 而不是一次性 {@code selectList}：
 * 范围可能覆盖几十万用户，全量加载会超出堆容量。ID 取回后由
 * {@link OutboundUserAssembler} 按批装配载荷。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class OutboundUserSelector {

    /**
     * 单次推送作业的用户数上限。与读侧 {@code DatabaseConnector.DEFAULT_MAX_RECORDS}
     * 同一意图：防止一次作业把客户方的库写穿。可在 {@code reverse_push_config.maxUsers} 调小。
     */
    public static final int DEFAULT_MAX_PUSH_USERS = 50_000;

    /** 取 ID 的分页大小，与 {@code SyncEngine.LINK_PAGE_SIZE} 对齐。 */
    private static final int PAGE_SIZE = 500;
    private static final int MAX_PAGE_LOOPS = 4000;

    private final UserLinkMapper userLinkMapper;
    private final UserMapper userMapper;
    private final UserOrgMapper userOrgMapper;
    private final OrgService orgService;

    /**
     * @param scope     解析后的范围，原样回传给调用方写进任务明细
     * @param userIds   按 ID 升序去重后的用户 ID；顺序稳定，便于按批切分与复现问题
     * @param truncated 命中上限被截断，调用方据此在任务里留一条警告
     */
    public record Selection(String scope, List<Long> userIds, boolean truncated) {

        public boolean isEmpty() {
            return userIds.isEmpty();
        }

        public int size() {
            return userIds.size();
        }
    }

    public Selection select(IdSourceEntity source, SourceConfig cfg) {
        String scope = resolveScope(cfg);
        int max = Math.max(1, cfg.pushInt("maxUsers", DEFAULT_MAX_PUSH_USERS));
        Set<Long> ids = switch (scope) {
            case SyncConstants.PUSH_SCOPE_LINKED -> linkedUserIds(source, max);
            case SyncConstants.PUSH_SCOPE_ORG -> orgUserIds(source, max);
            case SyncConstants.PUSH_SCOPE_TENANT -> tenantUserIds(source, max);
            // resolveScope 已经把取值限定成三个常量，走到这里只能是常量表被改过
            default -> throw new IllegalStateException("未处理的推送范围: " + scope);
        };
        boolean truncated = ids.size() > max;
        List<Long> userIds = new ArrayList<>(ids);
        if (truncated) {
            log.warn("反向推送范围 {} 命中 {} 个用户，超过上限 {}，本次只推送前 {} 个 sourceId={}",
                    scope, ids.size(), max, max, source.getId());
            userIds = userIds.subList(0, max);
        }
        return new Selection(scope, List.copyOf(userIds), truncated);
    }

    /** 缺省 {@code LINKED}；取值不认时直接拒绝，不猜一个范围出来。 */
    private String resolveScope(SourceConfig cfg) {
        String scope = cfg.pushStr("scope", SyncConstants.PUSH_SCOPE_LINKED).toUpperCase(Locale.ROOT);
        if (!SyncConstants.PUSH_SCOPE_LINKED.equals(scope)
                && !SyncConstants.PUSH_SCOPE_ORG.equals(scope)
                && !SyncConstants.PUSH_SCOPE_TENANT.equals(scope)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "反向推送范围只允许 LINKED / ORG / TENANT，当前值: " + scope);
        }
        return scope;
    }

    /**
     * 本源在 {@code nxi_user_link} 里有绑定的用户。
     *
     * <p>{@code provider_type} 取身份源类型的大写，与
     * {@code SyncEngine#upsertUserLink} 写入时的口径一致；{@code provider_kind} 必须是
     * {@code ID_SOURCE}，否则同租户里那条数值撞上本源 id 的上游登录绑定会被算成推送范围，
     * 把一个只从上游登进来的人推给下游系统。</p>
     */
    private Set<Long> linkedUserIds(IdSourceEntity source, int max) {
        String providerType = source.getType().toUpperCase(Locale.ROOT);
        Set<Long> ids = new LinkedHashSet<>();
        long pageNum = 1;
        while (pageNum <= MAX_PAGE_LOOPS && ids.size() < max) {
            Page<UserLinkEntity> page = userLinkMapper.selectPage(new Page<>(pageNum, PAGE_SIZE),
                    new LambdaQueryWrapper<UserLinkEntity>()
                            .eq(UserLinkEntity::getTenantId, source.getTenantId())
                            .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_ID_SOURCE)
                            .eq(UserLinkEntity::getProviderType, providerType)
                            .eq(UserLinkEntity::getProviderId, source.getId())
                            .select(UserLinkEntity::getUserId)
                            .orderByAsc(UserLinkEntity::getId));
            List<UserLinkEntity> records = page.getRecords();
            if (records == null || records.isEmpty()) {
                break;
            }
            records.forEach(link -> {
                if (link.getUserId() != null) {
                    ids.add(link.getUserId());
                }
            });
            if (records.size() < PAGE_SIZE || pageNum >= page.getPages()) {
                break;
            }
            pageNum++;
        }
        return ids;
    }

    /** 落地组织子树下的用户；未配置落地组织时拒绝，不静默退化成全租户。 */
    private Set<Long> orgUserIds(IdSourceEntity source, int max) {
        Long targetOrgId = source.getTargetOrgId();
        if (targetOrgId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "反向推送范围是 ORG，但该身份源没有配置落地组织，无法确定要推送哪些用户；"
                            + "请设置落地组织，或把范围改成 LINKED / TENANT");
        }
        List<Long> orgIds = orgService.subtreeOrgIds(source.getTenantId(), targetOrgId);
        Set<Long> ids = new LinkedHashSet<>();
        if (orgIds.isEmpty()) {
            return ids;
        }
        long pageNum = 1;
        while (pageNum <= MAX_PAGE_LOOPS && ids.size() < max) {
            Page<UserOrgEntity> page = userOrgMapper.selectPage(new Page<>(pageNum, PAGE_SIZE),
                    new LambdaQueryWrapper<UserOrgEntity>()
                            .eq(UserOrgEntity::getTenantId, source.getTenantId())
                            // MyBatis-Plus 的 in(column, 空集合) 会拼出非法的 IN ()，上面已判空
                            .in(UserOrgEntity::getOrgId, orgIds)
                            .select(UserOrgEntity::getUserId)
                            .orderByAsc(UserOrgEntity::getId));
            List<UserOrgEntity> records = page.getRecords();
            if (records == null || records.isEmpty()) {
                break;
            }
            records.forEach(relation -> {
                if (relation.getUserId() != null) {
                    ids.add(relation.getUserId());
                }
            });
            if (records.size() < PAGE_SIZE || pageNum >= page.getPages()) {
                break;
            }
            pageNum++;
        }
        return ids;
    }

    private Set<Long> tenantUserIds(IdSourceEntity source, int max) {
        Set<Long> ids = new LinkedHashSet<>();
        long pageNum = 1;
        while (pageNum <= MAX_PAGE_LOOPS && ids.size() < max) {
            Page<UserEntity> page = userMapper.selectPage(new Page<>(pageNum, PAGE_SIZE),
                    new LambdaQueryWrapper<UserEntity>()
                            .eq(UserEntity::getTenantId, source.getTenantId())
                            .select(UserEntity::getId)
                            .orderByAsc(UserEntity::getId));
            List<UserEntity> records = page.getRecords();
            if (records == null || records.isEmpty()) {
                break;
            }
            records.forEach(user -> {
                if (user.getId() != null) {
                    ids.add(user.getId());
                }
            });
            if (records.size() < PAGE_SIZE || pageNum >= page.getPages()) {
                break;
            }
            pageNum++;
        }
        return ids;
    }
}
