package com.nexusiam.sso.federation.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.entity.CredentialEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.CredentialMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.sso.federation.dto.UserLinkCreateRequest;
import com.nexusiam.sso.federation.dto.UserLinkQuery;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.mapper.UpstreamIdpMapper;
import com.nexusiam.sso.federation.vo.UserLinkVO;
import com.nexusiam.sync.entity.UserLinkEntity;
import com.nexusiam.sync.mapper.UserLinkMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 用户与上游身份的关联（{@code nxi_user_link}）。
 *
 * <p>这张表是联邦登录的唯一凭证：回调拿到上游的 {@code linkKey} 之后，能否登入某个本地账号
 * 完全取决于这里有没有一行 {@code ACTIVE} 记录。因此两条规则不可妥协：</p>
 * <ol>
 *   <li><b>关联键用 {@code unionId} 优先。</b>同一主体在企业微信/微信开放平台下，
 *       不同应用的 openid 是不同的；用 openid 关联会把一个人拆成多个账号。
 *       {@code ProviderUserInfo.linkKey()} 已经做了这个选择，这里只按它给的键查。</li>
 *   <li><b>解绑前要确认还有其他登录方式。</b>解除用户唯一的登录方式会使用户被锁定在账号之外，
 *       且无法自行恢复（找回口令要走邮箱/短信，很多联邦用户从未设置过口令）。
 *       {@link #unbindBlockReason} 在删除前检查口令凭据与其它可用关联，不通过就拒绝，
 *       管理员强制解绑必须显式带 {@code force=true}。</li>
 * </ol>
 *
 * <p>{@code provider_id} 是个多态列：本服务写的所有行都指向 {@code nxi_upstream_idp}，
 * 同步链路写的行指向 {@code nxi_id_source}，而两张表各自自增、数值会重复。因此
 * {@code provider_kind} 必须在每一个读写谓词里固定为本服务的那一侧：不带着它，
 * 一次登录就可能命中同数值上同步器建的那行而登入同步出来的账号，
 * 一次解绑也可能删除同步器的权威绑定。控制台的「账号关联」页仍然允许查看
 * 同步行（否则排障时它们完全不可见），但写操作一律拒绝，见 {@link #requireFederationLink}。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class UserLinkService {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";

    public static final String BIND_AUTO = "AUTO";
    public static final String BIND_MANUAL = "MANUAL";
    public static final String BIND_ADMIN = "ADMIN";

    /** 同步器写的行在列表页上的统一说法，与 {@link #requireFederationLink} 的拒绝文案同义。 */
    private static final String SYNC_ROW_REASON =
            "这条关联由身份源同步器维护，不能在这里解除或停用；请到对应的身份源里调整同步规则";

    /** 口令类凭据类型，与 {@code PasswordService.findActiveCredential} 用的同一组。 */
    private static final List<String> PASSWORD_TYPES = List.of("PASSWORD", "SM3_PASSWORD");

    private final UserLinkMapper userLinkMapper;
    private final UserMapper userMapper;
    private final CredentialMapper credentialMapper;
    private final UpstreamIdpMapper idpMapper;
    private final AuditService auditService;

    // ============================== 查询 ==============================

    public PageResult<UserLinkVO> page(Long tenantId, UserLinkQuery query) {
        LambdaQueryWrapper<UserLinkEntity> wrapper = new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getTenantId, tenantId)
                .eq(query.getUserId() != null, UserLinkEntity::getUserId, query.getUserId())
                // 按上游筛选时只可能是问「这个上游绑了谁」：provider_id 是多态列，
                // 同步行里同一个数值是 nxi_id_source 的主键，不加 kind 就会把另一条链路的
                // 绑定混入结果，而它们与上游关联在形态上完全相同
                .eq(query.getIdpId() != null, UserLinkEntity::getProviderKind, UserLinkEntity.KIND_UPSTREAM_IDP)
                .eq(query.getIdpId() != null, UserLinkEntity::getProviderId, query.getIdpId())
                .eq(hasText(query.getProviderType()), UserLinkEntity::getProviderType, upper(query.getProviderType()))
                .eq(hasText(query.getExternalId()), UserLinkEntity::getOpenId, trim(query.getExternalId()))
                .eq(hasText(query.getStatus()), UserLinkEntity::getStatus, upper(query.getStatus()));
        String keyword = query.getKeyword();
        if (hasText(keyword)) {
            String like = keyword.trim();
            wrapper.and(w -> w.like(UserLinkEntity::getOpenId, like)
                    .or().like(UserLinkEntity::getUnionId, like)
                    .or().like(UserLinkEntity::getDisplayName, like)
                    .or().like(UserLinkEntity::getEmail, like));
        }
        wrapper.orderByDesc(UserLinkEntity::getId);

        Page<UserLinkEntity> page = new Page<>(query.getPageNum(), query.getPageSize());
        userLinkMapper.selectPage(page, wrapper);
        return PageResult.of(toVOs(tenantId, page.getRecords(), true),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public UserLinkVO get(Long tenantId, Long id) {
        UserLinkEntity entity = requireOwned(tenantId, id);
        return toVOs(tenantId, List.of(entity), true).get(0);
    }

    /** 当前登录用户自己的关联，供个人设置页展示。 */
    public List<UserLinkVO> listMine(Long tenantId, Long userId) {
        List<UserLinkEntity> entities = userLinkMapper.selectList(new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getTenantId, tenantId)
                .eq(UserLinkEntity::getUserId, userId)
                // 个人设置页列的是「我的登录方式」。同步行不是一个可登录入口（它不走上游回调），
                // 混进来会让用户以为自己多一个可以解绑的登录方式，而解绑又会被拒
                .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_UPSTREAM_IDP)
                .orderByDesc(UserLinkEntity::getId));
        return toVOs(tenantId, entities, true);
    }

    private UserLinkEntity requireOwned(Long tenantId, Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "关联 ID 不能为空");
        }
        UserLinkEntity entity = userLinkMapper.selectOne(new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getId, id)
                .eq(UserLinkEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (entity == null) {
            // 跨租户同样报 NOT_FOUND，不泄露「这个 id 在别的租户存在」
            throw new BizException(ErrorCode.NOT_FOUND, "账号关联不存在: " + id);
        }
        return entity;
    }

    /**
     * 能被本服务修改的关联，必须是本租户的上游登录关联。
     *
     * <p>同步行由同步引擎维护（每一轮全量都会重新写它的 {@code user_id} 与 {@code status}），
     * 从联邦这一侧解除它没有修复意义：下一轮同步会按新的匹配规则把它建回来，
     * 而在那之间该用户已失去绑定。此处报错而不是静默成功，否则管理员会误以为已清除一条关联。</p>
     */
    private UserLinkEntity requireFederationLink(Long tenantId, Long id) {
        UserLinkEntity entity = requireOwned(tenantId, id);
        if (UserLinkEntity.KIND_UPSTREAM_IDP.equals(entity.getProviderKind())) {
            return entity;
        }
        throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                "这条关联不属于上游身份提供方（provider_kind=" + entity.getProviderKind() + "），"
                        + "由它自己的链路维护，不能在账号关联里解除或停用；"
                        + "身份源同步建的绑定请到对应的身份源里调整同步规则");
    }

    // ============================== 登录链路 ==============================

    /**
     * 按关联键找可用的关联。
     *
     * <p>只认 {@code ACTIVE}：被管理员停用的关联必须立刻失去登录能力，
     * 这是停用一条关联唯一的意义所在。</p>
     */
    public UserLinkEntity findActive(Long tenantId, Long idpId, String linkKey) {
        if (idpId == null || !hasText(linkKey)) {
            return null;
        }
        return userLinkMapper.selectOne(new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getTenantId, tenantId)
                .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_UPSTREAM_IDP)
                .eq(UserLinkEntity::getProviderId, idpId)
                .eq(UserLinkEntity::getStatus, STATUS_ACTIVE)
                .and(w -> w.eq(UserLinkEntity::getUnionId, linkKey.trim())
                        .or().eq(UserLinkEntity::getOpenId, linkKey.trim()))
                .orderByDesc(UserLinkEntity::getId)
                .last("LIMIT 1"));
    }

    /**
     * 按 (上游, 关联键) 查一行，<b>不限状态</b>。
     *
     * <p>登录链路必须能区分「从来没有关联过」和「关联过但被管理员停用了」：
     * 前者可以走自动关联/自动建号，后者必须直接拒绝。只用 {@link #findActive} 无法区分：
     * 两者都返回 null，被停用的关联会被自动关联策略绕过，停用操作不生效。</p>
     */
    public UserLinkEntity findAnyStatus(Long tenantId, Long idpId, String linkKey) {
        if (idpId == null || !hasText(linkKey)) {
            return null;
        }
        return findAny(tenantId, idpId, linkKey.trim());
    }

    /**
     * 建立或刷新一条关联。
     *
     * <p>已存在同一 (providerId, linkKey) 的行时只更新资料与 {@code last_login_at}，
     * 不改 {@code userId}——上游身份属于谁，只能由管理员显式解绑后重新绑定，
     * 不能在登录流程里被一次邮箱匹配改写。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public UserLinkEntity bind(Long tenantId, Long userId, Long idpId, String providerType,
                              String externalId, String unionId, String displayName,
                              String email, String avatar, Map<String, Object> rawProfile,
                              String bindMode) {
        String linkKey = hasText(unionId) ? unionId.trim() : trim(externalId);
        if (!hasText(linkKey)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "上游标识不能为空");
        }
        UserLinkEntity existing = findAny(tenantId, idpId, linkKey);
        if (existing != null) {
            if (!STATUS_ACTIVE.equals(existing.getStatus())) {
                // 停用的关联只能由管理员显式恢复。此处若仍执行更新，等于让登录流程自己绕过停用，
                // 而且下面会把 userId 改写成调用方传进来的值——那条关联可能本来就属于别的账号。
                log.warn("[federation] 拒绝绑定到已停用的关联: tenantId={} idpId={} linkKey={} linkId={}",
                        tenantId, idpId, linkKey, existing.getId());
                throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                        "该上游身份与平台账号的关联已被停用，请联系管理员在「账号关联」中重新启用");
            }
            UserLinkEntity update = new UserLinkEntity();
            update.setId(existing.getId());
            update.setDisplayName(emptyToNull(displayName));
            update.setEmail(emptyToNull(email));
            update.setAvatar(emptyToNull(avatar));
            update.setRawProfile(rawProfile == null || rawProfile.isEmpty() ? null : JsonUtils.toJson(rawProfile));
            update.setLastLoginAt(LocalDateTime.now());
            userLinkMapper.updateById(update);
            return userLinkMapper.selectById(existing.getId());
        }
        UserLinkEntity entity = UserLinkEntity.builder()
                .tenantId(tenantId)
                .userId(userId)
                .providerType(hasText(providerType) ? upper(providerType) : null)
                .providerKind(UserLinkEntity.KIND_UPSTREAM_IDP)
                .providerId(idpId)
                // open_id 是 NOT NULL 且进了 uk_user_link 唯一键；只给 unionId 的厂商（微信/钉钉体系）
                // externalId 为空，直接落 null 会撞约束，用关联键兜底
                .openId(hasText(externalId) ? externalId.trim() : linkKey)
                .unionId(emptyToNull(unionId))
                .displayName(emptyToNull(displayName))
                .email(emptyToNull(email))
                .avatar(emptyToNull(avatar))
                .rawProfile(rawProfile == null || rawProfile.isEmpty() ? null : JsonUtils.toJson(rawProfile))
                .bindMode(hasText(bindMode) ? upper(bindMode) : BIND_AUTO)
                .status(STATUS_ACTIVE)
                .lastLoginAt(LocalDateTime.now())
                .build();
        try {
            userLinkMapper.insert(entity);
        } catch (DuplicateKeyException e) {
            // 并发回调（同一个人开了两个标签页）撞 uk_user_link：以库里那一行为准
            UserLinkEntity winner = findAny(tenantId, idpId, linkKey);
            if (winner == null) {
                throw e;
            }
            if (winner.getUserId() != null && !winner.getUserId().equals(userId)) {
                log.warn("[user-link] 并发绑定发现该上游身份已属于他人: tenantId={} idpId={} linkKey={} owner={}",
                        tenantId, idpId, linkKey, winner.getUserId());
                throw new BizException(ErrorCode.ACCOUNT_LINK_FORBIDDEN,
                        "这个上游身份已经关联到另一个平台账号，不能重复关联；如需变更请联系管理员");
            }
            log.info("[user-link] 并发绑定，改用既有记录: tenantId={} idpId={} linkKey={} linkId={}",
                    tenantId, idpId, linkKey, winner.getId());
            return winner;
        }
        return entity;
    }

    private UserLinkEntity findAny(Long tenantId, Long idpId, String linkKey) {
        return userLinkMapper.selectOne(new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getTenantId, tenantId)
                .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_UPSTREAM_IDP)
                .eq(UserLinkEntity::getProviderId, idpId)
                .and(w -> w.eq(UserLinkEntity::getUnionId, linkKey)
                        .or().eq(UserLinkEntity::getOpenId, linkKey))
                .orderByDesc(UserLinkEntity::getId)
                .last("LIMIT 1"));
    }

    // ============================== 管理端写操作 ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, UserLinkCreateRequest request) {
        UpstreamIdpEntity idp = idpMapper.selectOne(new LambdaQueryWrapper<UpstreamIdpEntity>()
                .eq(UpstreamIdpEntity::getId, request.getIdpId())
                .eq(UpstreamIdpEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (idp == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "上游身份源不存在: " + request.getIdpId());
        }
        UserEntity user = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getId, request.getUserId())
                .eq(UserEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (user == null) {
            throw new BizException(ErrorCode.USER_NOT_FOUND, "用户不存在: " + request.getUserId());
        }
        String linkKey = hasText(request.getUnionId())
                ? request.getUnionId().trim() : request.getExternalId().trim();
        UserLinkEntity clash = findAny(tenantId, idp.getId(), linkKey);
        if (clash != null) {
            throw new BizException(ErrorCode.CONFLICT, clash.getUserId() != null
                    && clash.getUserId().equals(request.getUserId())
                    ? "该用户已经与这个上游身份关联"
                    : "该上游身份已经关联到用户 " + clash.getUserId()
                            + "；一个上游身份只能属于一个人，请先解除原有关联");
        }
        UserLinkEntity entity = UserLinkEntity.builder()
                .tenantId(tenantId)
                .userId(user.getId())
                .providerType(idp.getType())
                .providerKind(UserLinkEntity.KIND_UPSTREAM_IDP)
                .providerId(idp.getId())
                .openId(emptyToNull(request.getExternalId()))
                .unionId(emptyToNull(request.getUnionId()))
                .displayName(emptyToNull(request.getDisplayName()))
                .email(emptyToNull(request.getEmail()))
                .avatar(emptyToNull(request.getAvatar()))
                .bindMode(hasText(request.getBindMode()) ? upper(request.getBindMode()) : BIND_ADMIN)
                .status(STATUS_ACTIVE)
                .build();
        try {
            userLinkMapper.insert(entity);
        } catch (DuplicateKeyException e) {
            throw new BizException(ErrorCode.CONFLICT, "该上游身份已经存在关联记录", e);
        }
        audit(tenantId, "user_link.created", AuditResult.SUCCESS, entity.getId(), user.getUsername(),
                detailOf(idp, entity), AuditSeverity.WARN, null, null);
        return entity.getId();
    }

    /**
     * 解除关联。
     *
     * @param force 管理员显式强解；为 false 时若这是用户唯一可用的登录方式会被拒绝
     */
    @Transactional(rollbackFor = Exception.class)
    public void unlink(Long tenantId, Long id, boolean force) {
        UserLinkEntity entity = requireFederationLink(tenantId, id);
        if (!force) {
            String block = unbindBlockReason(tenantId, entity);
            if (block != null) {
                throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, block
                        + "；确认要强制解除请带 force=true，解除后该用户将无法再从这个上游登录");
            }
        }
        int affected = userLinkMapper.delete(new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getId, id)
                .eq(UserLinkEntity::getTenantId, tenantId)
                .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_UPSTREAM_IDP));
        if (affected == 0) {
            throw new BizException(ErrorCode.NOT_FOUND, "账号关联不存在或已被删除: " + id);
        }
        UpstreamIdpEntity idp = findIdp(tenantId, entity.getProviderId());
        audit(tenantId, "user_link.deleted", AuditResult.SUCCESS, id,
                entity.getUnionId() != null ? entity.getUnionId() : entity.getOpenId(),
                detailOf(idp, entity), AuditSeverity.WARN, null,
                force ? "管理员强制解除唯一登录方式" : null);
    }

    /**
     * 启用 / 停用一条关联。
     *
     * <p>登录链路会显式拒绝停用的关联（见 {@link #findAnyStatus}），并提示用户找管理员重新启用；
     * 没有这个方法，那句提示就是一个谁都执行不了的空承诺。</p>
     *
     * <p>与 {@link #unlink} 不同，这里不拦「唯一登录方式」：停用可逆，
     * 而把人从这条路上暂时挡下来往往正是管理员想要的效果。这一事实会记进审计明细。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public void changeStatus(Long tenantId, Long id, String status) {
        UserLinkEntity entity = requireFederationLink(tenantId, id);
        String target = upper(status);
        if (!STATUS_ACTIVE.equals(target) && !STATUS_DISABLED.equals(target)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "status 只能是 ACTIVE 或 DISABLED");
        }
        if (target.equals(entity.getStatus())) {
            return;
        }
        // update-strategy=not_null：只带 id 与 status 的实体不会把其它列写成 null
        UserLinkEntity update = new UserLinkEntity();
        update.setId(entity.getId());
        update.setStatus(target);
        userLinkMapper.updateById(update);

        UpstreamIdpEntity idp = findIdp(tenantId, entity.getProviderId());
        Map<String, Object> detail = detailOf(idp, entity);
        detail.put("from", entity.getStatus());
        detail.put("to", target);
        if (STATUS_DISABLED.equals(target)) {
            String block = unbindBlockReason(tenantId, entity);
            if (block != null) {
                detail.put("noOtherLoginMethod", block);
            }
        }
        audit(tenantId, "user_link.status_changed", AuditResult.SUCCESS, id,
                entity.getUnionId() != null ? entity.getUnionId() : entity.getOpenId(),
                detail, AuditSeverity.WARN, null, null);
    }

    /** 自助解绑：只能动自己的关联，不提供强制解绑。 */
    @Transactional(rollbackFor = Exception.class)
    public void unlinkMine(Long tenantId, Long userId, Long id) {
        UserLinkEntity entity = requireFederationLink(tenantId, id);
        if (!userId.equals(entity.getUserId())) {
            throw new BizException(ErrorCode.FORBIDDEN, "只能解除自己的账号关联");
        }
        String block = unbindBlockReason(tenantId, entity);
        if (block != null) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, block
                    + "；请先设置登录口令或绑定其它登录方式，再来解除这一条");
        }
        // WHERE 里再带一次 tenant_id 与 kind：不依赖前置检查（TOCTOU 窗口内行可能被改写）
        int affected = userLinkMapper.delete(new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getId, id)
                .eq(UserLinkEntity::getTenantId, tenantId)
                .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_UPSTREAM_IDP));
        if (affected == 0) {
            throw new BizException(ErrorCode.NOT_FOUND, "账号关联不存在或已被删除: " + id);
        }
        audit(tenantId, "user_link.self_unlinked", AuditResult.SUCCESS, id,
                entity.getUnionId() != null ? entity.getUnionId() : entity.getOpenId(),
                Map.of("userId", userId), AuditSeverity.INFO, null, null);
    }

    /**
     * 解除这条关联之后，用户还有没有别的门可以进。
     *
     * @return 不可解绑的原因；可以解绑时返回 null
     */
    public String unbindBlockReason(Long tenantId, UserLinkEntity entity) {
        Long userId = entity.getUserId();
        if (userId == null) {
            return null;
        }
        Long credentials = credentialMapper.selectCount(new LambdaQueryWrapper<CredentialEntity>()
                .eq(CredentialEntity::getTenantId, tenantId)
                .eq(CredentialEntity::getUserId, userId)
                .eq(CredentialEntity::getStatus, STATUS_ACTIVE));
        if (credentials != null && credentials > 0) {
            return null;
        }
        Long otherLinks = userLinkMapper.selectCount(new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getTenantId, tenantId)
                .eq(UserLinkEntity::getUserId, userId)
                .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_UPSTREAM_IDP)
                .eq(UserLinkEntity::getStatus, STATUS_ACTIVE)
                .ne(UserLinkEntity::getId, entity.getId()));
        if (otherLinks != null && otherLinks > 0) {
            return null;
        }
        return "该用户没有任何可用的口令凭据，解除这条关联后就没有其它登录方式了";
    }

    // ============================== VO 装配 ==============================

    private List<UserLinkVO> toVOs(Long tenantId, List<UserLinkEntity> entities, boolean checkUnbindable) {
        if (entities == null || entities.isEmpty()) {
            return List.of();
        }
        List<Long> userIdList = new ArrayList<>();
        List<Long> idpIdList = new ArrayList<>();
        for (UserLinkEntity entity : entities) {
            if (entity.getUserId() != null && !userIdList.contains(entity.getUserId())) {
                userIdList.add(entity.getUserId());
            }
            // 只对上游关联收集 provider_id：同步行里的同一个数值是 nxi_id_source 的主键，
            // 拿去查上游表会命中另一张表的同名行，把不相干的上游编码显示成这条绑定的来源
            if (entity.getProviderId() != null
                    && UserLinkEntity.KIND_UPSTREAM_IDP.equals(entity.getProviderKind())
                    && !idpIdList.contains(entity.getProviderId())) {
                idpIdList.add(entity.getProviderId());
            }
        }
        Map<Long, UserEntity> users = userIdList.isEmpty() ? Map.of()
                : userMapper.selectList(new LambdaQueryWrapper<UserEntity>()
                        .eq(UserEntity::getTenantId, tenantId)
                        .in(UserEntity::getId, userIdList)).stream()
                        .collect(LinkedHashMap::new, (map, user) -> map.put(user.getId(), user), Map::putAll);
        Map<Long, UpstreamIdpEntity> idps = idpIdList.isEmpty() ? Map.of()
                : idpMapper.selectList(new LambdaQueryWrapper<UpstreamIdpEntity>()
                        .eq(UpstreamIdpEntity::getTenantId, tenantId)
                        .in(UpstreamIdpEntity::getId, idpIdList)).stream()
                        .collect(LinkedHashMap::new, (map, idp) -> map.put(idp.getId(), idp), Map::putAll);

        List<UserLinkVO> result = new ArrayList<>(entities.size());
        for (UserLinkEntity entity : entities) {
            UserEntity user = entity.getUserId() == null ? null : users.get(entity.getUserId());
            UpstreamIdpEntity idp = entity.getProviderId() == null
                    || !UserLinkEntity.KIND_UPSTREAM_IDP.equals(entity.getProviderKind())
                    ? null : idps.get(entity.getProviderId());
            // 同步行在列表里仍然可见（排障时要能看到同步器到底建了什么），但它不是登录方式，
            // 也不允许在本页解除：把原因直接算好带回去，比让管理员点一下再收到一个 403 好
            boolean foreignOwned = !UserLinkEntity.KIND_UPSTREAM_IDP.equals(entity.getProviderKind());
            String block = foreignOwned ? SYNC_ROW_REASON : (checkUnbindable ? unbindBlockReason(tenantId, entity) : null);
            result.add(UserLinkVO.builder()
                    .id(entity.getId())
                    .tenantId(entity.getTenantId())
                    .userId(entity.getUserId())
                    .username(user == null ? null : user.getUsername())
                    .userDisplayName(user == null ? null
                            : (hasText(user.getDisplayName()) ? user.getDisplayName() : user.getNickname()))
                    .providerType(entity.getProviderType())
                    .providerKind(entity.getProviderKind())
                    .providerId(entity.getProviderId())
                    .providerCode(idp == null ? null : idp.getCode())
                    .providerName(idp == null ? null : idp.getName())
                    .openId(entity.getOpenId())
                    .unionId(entity.getUnionId())
                    .displayName(entity.getDisplayName())
                    .email(entity.getEmail())
                    .avatar(entity.getAvatar())
                    .rawProfile(entity.getRawProfile())
                    .bindMode(entity.getBindMode())
                    .status(entity.getStatus())
                    .lastLoginAt(entity.getLastLoginAt())
                    .createdAt(entity.getCreatedAt())
                    .updatedAt(entity.getUpdatedAt())
                    .unbindable(block == null)
                    .unbindBlockReason(block)
                    .build());
        }
        return result;
    }

    /**
     * 按本租户取一条上游身份源，取不到就返回 null。
     *
     * <p>不用 {@code selectById}：审计明细里的 {@code providerCode} 是给人看的，
     * 拿一个不带 {@code tenant_id} 的查询去填它，在 {@code requireFederationLink} 之后
     * 的窗口里行被换租户时，会将其他租户的上游编码写入本租户的审计流水。</p>
     */
    private UpstreamIdpEntity findIdp(Long tenantId, Long idpId) {
        if (idpId == null) {
            return null;
        }
        return idpMapper.selectOne(new LambdaQueryWrapper<UpstreamIdpEntity>()
                .eq(UpstreamIdpEntity::getId, idpId)
                .eq(UpstreamIdpEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
    }

    private Map<String, Object> detailOf(UpstreamIdpEntity idp, UserLinkEntity entity) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("userId", entity.getUserId());
        detail.put("providerType", entity.getProviderType());
        detail.put("providerKind", entity.getProviderKind());
        detail.put("providerId", entity.getProviderId());
        detail.put("providerCode", idp == null ? null : idp.getCode());
        detail.put("bindMode", entity.getBindMode());
        // 只放关联键，rawProfile 里可能有手机号与邮箱原文，不进审计明细
        detail.put("linkKey", entity.getUnionId() != null ? entity.getUnionId() : entity.getOpenId());
        return detail;
    }

    private void audit(Long tenantId, String eventType, AuditResult result, Long targetId, String targetName,
                       Map<String, Object> detail, AuditSeverity severity, String errorCode, String errorMessage) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.USER_ADMIN)
                .eventType(eventType)
                .action(eventType.substring(eventType.indexOf('.') + 1))
                .result(result)
                .severity(severity)
                .actorType("USER")
                .actorId(SecurityUtils.currentUserId() == null ? null : String.valueOf(SecurityUtils.currentUserId()))
                .actorName(SecurityUtils.currentUsername())
                .targetType("USER_LINK")
                .targetId(targetId == null ? null : String.valueOf(targetId))
                .targetName(targetName)
                .resource("user-link")
                .detail(detail)
                .errorCode(errorCode)
                .errorMessage(errorMessage)
                .build());
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String upper(String value) {
        return hasText(value) ? value.trim().toUpperCase(Locale.ROOT) : null;
    }

    private static String trim(String value) {
        return value == null ? null : value.trim();
    }

    private static String emptyToNull(String value) {
        return hasText(value) ? value.trim() : null;
    }
}
