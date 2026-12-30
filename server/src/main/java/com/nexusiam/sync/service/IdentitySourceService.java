package com.nexusiam.sync.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.service.MergeFieldProvider;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.meta.IamFieldCatalog;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ConnectorCapabilities;
import com.nexusiam.sync.connector.ConnectorException;
import com.nexusiam.sync.connector.ConnectorRegistry;
import com.nexusiam.sync.connector.DatabaseConnector;
import com.nexusiam.sync.connector.IdentitySourceConnector;
import com.nexusiam.sync.connector.SourceConfig;
import com.nexusiam.sync.dto.IdentitySourceQuery;
import com.nexusiam.sync.dto.IdentitySourceSaveRequest;
import com.nexusiam.sync.dto.IdentitySourceTestRequest;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.entity.SyncJobEntity;
import com.nexusiam.sync.entity.SyncScheduledJobEntity;
import com.nexusiam.sync.entity.UserLinkEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.SyncJobMapper;
import com.nexusiam.sync.mapper.SyncScheduledJobMapper;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.mapping.FieldMapper;
import com.nexusiam.sync.mapping.FieldMappingRule;
import com.nexusiam.sync.mapping.SyncTargetFieldProvider;
import com.nexusiam.sync.scheduler.SyncScheduler;
import com.nexusiam.sync.vo.ConnectorCapabilityVO;
import com.nexusiam.sync.vo.ConnectionTestVO;
import com.nexusiam.sync.vo.IdentitySourceVO;
import com.nexusiam.sync.vo.ScheduledJobVO;
import com.nexusiam.sync.vo.SourceTypeVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;

/**
 * 身份源 CRUD、启停、连接测试与类型元数据。
 *
 * <p>四件事在这里收口：</p>
 * <ol>
 *   <li><b>按类型校验 config。</b>{@code nxi_id_source.config} 是形状随 {@code type} 变化的 JSON，
 *       DDL 只能保证它是合法 JSON；真正的契约由 {@link SourceConfigValidator} 按各连接器
 *       <i>实际读取的键</i>给出，缺键、多键、值形态非法都在保存时就用中文精确报错，
 *       而不是等到第一次同步时才在连接器内部报错。</li>
 *   <li><b>按词表校验 fieldMapping 与 mergeFields。</b>这两个 JSON 列写的是「IAM 字段名」，
 *       而名字对不对只有 {@code FieldMapper.map} 的 switch 与 {@code UserService.updateFromSource}
 *       的 {@code allowed(...)} 决定。两者对认不出的名字都不报错：前者当成扩展属性键，后者直接不合并。
 *       因此保存时用统一字段目录（{@link IamFieldCatalog}）校验，该目录同时是控制台下拉框的数据源。</li>
 *   <li><b>凭据只进不出。</b>写库前经 {@link SourceConfigSecrets#encryptTree} 加密，
 *       出参一律经 {@link SourceConfigSecrets#maskTree} 脱敏，{@code webhook_secret}
 *       连掩码都不回显（只给 {@code webhookSecretSet} 布尔位）。更新时前端回传的
 *       {@code ******} 会被 {@link SourceConfigSecrets#mergeSecrets} 还原成库里的密文，
 *       不会把掩码字符串当新口令存进去。</li>
 *   <li><b>配置一变，调度就跟着变。</b>每次 create/update/changeStatus/delete 之后都调
 *       {@link SyncScheduler#refresh}，让 cron 触发器与库里状态严格一致；
 *       否则会出现「已停用的身份源仍在定时同步」。</li>
 * </ol>
 *
 * <p>多租户：本项目刻意没有启用 {@code TenantLineInnerInterceptor}，所有查询都手写
 * {@code tenant_id} 条件。任何按 id 的读取都先过 {@link #requireOwned}。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class IdentitySourceService {

    /**
     * DDL（{@code 01_core_identity.sql} 中 {@code nxi_id_source.type} 的注释）声明过的类型。
     *
     * <p>与 {@link SourceConfigValidator} 的契约表分开维护：契约表来自「进程里注册了哪些连接器」，
     * 这个列表来自「库允许写哪些值」。两者不一致时（DDL 声明了但没有连接器），{@link #types()}
     * 把该类型标成 {@code available=false} 暴露给控制台，而不是在运行期以 {@code UNSUPPORTED} 失败。</p>
     */
    private static final List<String> DECLARED_TYPES = List.of(
            SyncConstants.TYPE_LDAP,
            SyncConstants.TYPE_AD,
            SyncConstants.TYPE_DINGTALK,
            SyncConstants.TYPE_FEISHU,
            SyncConstants.TYPE_WECOM,
            SyncConstants.TYPE_SCIM,
            SyncConstants.TYPE_CSV,
            DatabaseConnector.TYPE_DATABASE);

    /** {@code nxi_id_source.code} 列宽。 */
    private static final int CODE_MAX = 64;
    /** {@code nxi_id_source.cron_expression} 列宽。 */
    private static final int CRON_MAX = 64;

    private final IdSourceMapper idSourceMapper;
    private final SyncJobMapper syncJobMapper;
    private final SyncScheduledJobMapper scheduledJobMapper;
    private final UserLinkMapper userLinkMapper;
    /** 落地组织的存在性与租户归属校验，口径与 {@code UpstreamIdpService.checkTargetOrg} 一致。 */
    private final OrgService orgService;
    /**
     * 落地应用的存在性与租户归属校验。
     *
     * <p>用 mapper 而不是 {@code AppService}：后者已 import 本包的 {@code SourceConfigSecrets}，
     * 反向依赖会让 sync.service 与 app.service 互相引用。{@code app.mapper} 没有指回 sync 的边，
     * {@code OidcTokenGovernanceService} 直接读 {@code AppMapper} 同理。</p>
     */
    private final AppMapper appMapper;
    private final SourceConfigValidator configValidator;
    private final SourceConfigSecrets secrets;
    private final ConnectorRegistry connectorRegistry;
    private final SyncScheduler syncScheduler;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final IamFieldCatalog fieldCatalog;
    private final FieldMapper fieldMapper;

    // ============================== 查询 ==============================

    public PageResult<IdentitySourceVO> page(Long tenantId, IdentitySourceQuery query) {
        String keyword = query.getKeyword();
        LambdaQueryWrapper<IdSourceEntity> wrapper = new LambdaQueryWrapper<IdSourceEntity>()
                .eq(IdSourceEntity::getTenantId, tenantId)
                .eq(trimToNull(query.getType()) != null, IdSourceEntity::getType,
                        upperOrNull(query.getType()))
                .eq(trimToNull(query.getDirection()) != null, IdSourceEntity::getDirection,
                        upperOrNull(query.getDirection()))
                .eq(trimToNull(query.getSyncMode()) != null, IdSourceEntity::getSyncMode,
                        upperOrNull(query.getSyncMode()))
                .eq(trimToNull(query.getStatus()) != null, IdSourceEntity::getStatus,
                        upperOrNull(query.getStatus()))
                .eq(trimToNull(query.getLastSyncStatus()) != null, IdSourceEntity::getLastSyncStatus,
                        upperOrNull(query.getLastSyncStatus()))
                .and(keyword != null, w -> w
                        .like(IdSourceEntity::getCode, keyword).or()
                        .like(IdSourceEntity::getName, keyword))
                .orderByDesc(IdSourceEntity::getId);
        applyScheduledFilter(wrapper, query.getScheduled());
        Page<IdSourceEntity> page = idSourceMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        List<IdSourceEntity> records = page.getRecords();
        if (records.isEmpty()) {
            return PageResult.empty(page.getCurrent(), page.getSize());
        }
        List<Long> ids = records.stream().map(IdSourceEntity::getId).toList();
        Map<Long, Long> runningJobIds = runningJobIds(tenantId, ids);
        Map<Long, LocalDateTime> nextRuns = syncScheduler.nextRunAtBatch(ids);
        List<IdentitySourceVO> vos = records.stream()
                .map(source -> toVO(source, runningJobIds.get(source.getId()), nextRuns.get(source.getId())))
                .toList();
        return PageResult.of(vos, page.getTotal(), page.getCurrent(), page.getSize());
    }

    /**
     * 「只看配了定时的身份源」是一个 NULL 判断，不是等值比较，
     * 因此单独抽出来：{@code LambdaQueryWrapper} 的条件式重载无法表达 isNull/isNotNull 的取反组合。
     */
    private void applyScheduledFilter(LambdaQueryWrapper<IdSourceEntity> wrapper, Boolean scheduled) {
        if (scheduled == null) {
            return;
        }
        if (scheduled) {
            wrapper.isNotNull(IdSourceEntity::getCronExpression)
                    .ne(IdSourceEntity::getCronExpression, "");
        } else {
            wrapper.and(w -> w.isNull(IdSourceEntity::getCronExpression)
                    .or().eq(IdSourceEntity::getCronExpression, ""));
        }
    }

    public IdentitySourceVO get(Long tenantId, Long id) {
        IdSourceEntity source = requireOwned(tenantId, id);
        Map<Long, Long> running = runningJobIds(tenantId, List.of(id));
        return toVO(source, running.get(id), syncScheduler.nextRunAt(id));
    }

    /**
     * 按 id 取本租户的身份源，取不到就报 {@code NOT_FOUND}。
     *
     * <p>跨租户访问也走 {@code NOT_FOUND} 而不是 {@code FORBIDDEN}：不向调用方泄露
     * 「这个 id 在别的租户存在」。</p>
     */
    public IdSourceEntity requireOwned(Long tenantId, Long id) {
        if (id == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "身份源 ID 不能为空");
        }
        IdSourceEntity source = idSourceMapper.selectOne(new LambdaQueryWrapper<IdSourceEntity>()
                .eq(IdSourceEntity::getId, id)
                .eq(IdSourceEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (source == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "身份源不存在: " + id);
        }
        return source;
    }

    // ============================== 写操作 ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, IdentitySourceSaveRequest request) {
        String type = configValidator.normalizeType(request.getType());
        String code = request.getCode().trim();
        if (codeExists(tenantId, code, null)) {
            throw new BizException(ErrorCode.CONFLICT, "身份源编码已存在: " + code);
        }
        String cron = requireCron(request.getCronExpression());
        Map<String, Object> config = new LinkedHashMap<>(request.getConfig());
        Set<String> dataTypes = normalizeDataTypeSet(request.getDataTypes());
        configValidator.validate(type, config, dataTypes);
        validateFieldVocabulary(tenantId, request.getFieldMapping(), request.getMergeFields());
        checkTargetOrg(tenantId, request.getTargetOrgId());
        Long targetAppId = normalizeTargetAppId(request.getTargetAppId());
        checkTargetApp(tenantId, targetAppId);
        String direction = resolveDirection(type, request.getDirection());
        boolean reversePush = Boolean.TRUE.equals(request.getReversePushEnabled());
        if (reversePush) {
            configValidator.validatePushConfig(type, config, request.getReversePushConfig(),
                    request.getTargetOrgId());
        }

        IdSourceEntity entity = IdSourceEntity.builder()
                .tenantId(tenantId)
                .code(code)
                .name(request.getName().trim())
                .type(type)
                .direction(direction)
                .dataTypes(joinDataTypes(dataTypes))
                .config(writeJson(secrets.encryptTree(tenantId, config), "config"))
                .fieldMapping(request.getFieldMapping() == null ? null
                        : writeJson(request.getFieldMapping(), "fieldMapping"))
                .syncMode(resolveSyncMode(type, request.getSyncMode()))
                .conflictStrategy(upperOrDefault(request.getConflictStrategy(), SyncConstants.CONFLICT_SOURCE_WINS))
                .mergeFields(request.getMergeFields() == null ? null
                        : writeJson(normalizeList(request.getMergeFields()), "mergeFields"))
                .cronExpression(cron)
                .autoCreateUser(toFlag(request.getAutoCreateUser(), true))
                .autoDisableUser(toFlag(request.getAutoDisableUser(), true))
                .autoDeleteUser(toFlag(request.getAutoDeleteUser(), false))
                .targetOrgId(request.getTargetOrgId())
                .targetAppId(targetAppId)
                .reversePushEnabled(toFlag(request.getReversePushEnabled(), false))
                .reversePushConfig(request.getReversePushConfig() == null ? null
                        : writeJson(secrets.encryptTree(tenantId, request.getReversePushConfig()),
                        "reversePushConfig"))
                .webhookSecret(secrets.encryptWebhookSecret(tenantId, request.getWebhookSecret()))
                .status(upperOrDefault(request.getStatus(), SyncConstants.SOURCE_ACTIVE))
                .build();
        try {
            idSourceMapper.insert(entity);
        } catch (DuplicateKeyException e) {
            // 两个请求同时通过上面的 codeExists 预检时，唯一键 uk_idsource_code 是最后的一道闸
            throw new BizException(ErrorCode.CONFLICT, "身份源编码已存在: " + code, e);
        }
        // 在事务内武装：事务回滚会短暂留下一个指向不存在身份源的触发器，但 SyncScheduler.fire
        // 每次重读身份源，读不到即自动解除并记 SKIPPED，可自愈。
        // 放到 afterCommit 里则本方法返回给前端的 scheduleArmed 恒为 false。
        syncScheduler.refresh(entity);
        audit(tenantId, "id_source.created", AuditResult.SUCCESS, entity.getId(), entity.getCode(),
                Map.of("type", type, "direction", direction, "code", code,
                        "cron", cron == null ? "" : cron,
                        "scheduleArmed", syncScheduler.isArmed(entity.getId())));
        publish(tenantId, "created", entity);
        log.info("[sync] 身份源已创建 id={} code={} type={} tenantId={}", entity.getId(), code, type, tenantId);
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long id, IdentitySourceSaveRequest request) {
        IdSourceEntity existing = requireOwned(tenantId, id);
        String type = request.getType() == null || request.getType().isBlank()
                ? existing.getType()
                : configValidator.normalizeType(request.getType());
        if (!type.equalsIgnoreCase(orDefault(existing.getType(), type))) {
            guardTypeChange(tenantId, existing, type);
        }
        String code = request.getCode() == null || request.getCode().isBlank()
                ? existing.getCode()
                : request.getCode().trim();
        if (!code.equals(existing.getCode()) && codeExists(tenantId, code, id)) {
            throw new BizException(ErrorCode.CONFLICT, "身份源编码已存在: " + code);
        }
        String cron = requireCron(request.getCronExpression());
        Map<String, Object> storedConfig = JsonUtils.toMap(existing.getConfig());
        Map<String, Object> config = secrets.mergeSecrets(request.getConfig(), storedConfig);
        // dataTypes 省略（null）= 不改分类，沿库里现有值参与本次校验；给了（含空列表）= 以新值为准
        Set<String> dataTypes = request.getDataTypes() == null
                ? normalizeDataTypeSet(csvToList(existing.getDataTypes()))
                : normalizeDataTypeSet(request.getDataTypes());
        configValidator.validate(type, config, dataTypes);
        validateFieldVocabulary(tenantId, request.getFieldMapping(), request.getMergeFields());
        checkTargetOrg(tenantId, request.getTargetOrgId());
        Long targetAppId = normalizeTargetAppId(request.getTargetAppId());
        checkTargetApp(tenantId, targetAppId);
        Map<String, Object> storedPushConfig = JsonUtils.toMap(existing.getReversePushConfig());
        Map<String, Object> pushConfig = secrets.mergeSecrets(request.getReversePushConfig(), storedPushConfig);
        boolean reversePush = request.getReversePushEnabled() == null
                ? flag(existing.getReversePushEnabled(), false)
                : request.getReversePushEnabled();
        if (reversePush) {
            // mergeSecrets(null, stored) 返回空表，只把库里的凭据键原样取回。
            // 请求没带 reversePushConfig 时不能用合并结果校验：那会用一张空表判定「推送配置不合法」，
            // 改个名字都会 400。校验对象必须是本次保存后真正生效的那份。
            configValidator.validatePushConfig(type, config,
                    request.getReversePushConfig() == null ? storedPushConfig : pushConfig,
                    request.getTargetOrgId());
        }

        // 用 UpdateWrapper 逐列赋值：webhookSecret 为 null 表示「不修改」，
        // 而 updateById 会忽略 null 字段——这里正是要利用这一点，其余列则显式写入。
        IdSourceEntity update = new IdSourceEntity();
        update.setId(id);
        update.setCode(code);
        update.setName(request.getName() == null || request.getName().isBlank()
                ? existing.getName() : request.getName().trim());
        update.setType(type);
        update.setDirection(resolveDirection(type, request.getDirection() == null
                ? existing.getDirection() : request.getDirection()));
        update.setConfig(writeJson(secrets.encryptTree(tenantId, config), "config"));
        if (request.getFieldMapping() != null) {
            update.setFieldMapping(writeJson(request.getFieldMapping(), "fieldMapping"));
        }
        update.setSyncMode(resolveSyncMode(type, request.getSyncMode() == null
                ? existing.getSyncMode() : request.getSyncMode()));
        update.setConflictStrategy(upperOrDefault(request.getConflictStrategy() == null
                ? existing.getConflictStrategy() : request.getConflictStrategy(),
                SyncConstants.CONFLICT_SOURCE_WINS));
        if (request.getMergeFields() != null) {
            update.setMergeFields(writeJson(normalizeList(request.getMergeFields()), "mergeFields"));
        }
        // cronExpression、targetOrgId 与 targetAppId 这三列在这里刻意不赋值：MyBatis-Plus 全局的
        // NOT_NULL 更新策略会忽略 null 字段，而它们都必须支持清空
        // （取消定时同步、解绑落地组织、把角色/权限点收回平台档），走实体写得进值、清不掉列。
        // 三列统一交给下面那条 UpdateWrapper 写入与清空；只实现清空一半会让改值动作落不了库。
        update.setAutoCreateUser(toFlag(request.getAutoCreateUser(), flag(existing.getAutoCreateUser(), true)));
        update.setAutoDisableUser(toFlag(request.getAutoDisableUser(), flag(existing.getAutoDisableUser(), true)));
        update.setAutoDeleteUser(toFlag(request.getAutoDeleteUser(), flag(existing.getAutoDeleteUser(), false)));
        update.setReversePushEnabled(toFlag(request.getReversePushEnabled(),
                flag(existing.getReversePushEnabled(), false)));
        if (request.getReversePushConfig() != null) {
            update.setReversePushConfig(writeJson(secrets.encryptTree(tenantId, pushConfig), "reversePushConfig"));
        }
        if (!secrets.isUnchangedSecret(request.getWebhookSecret())) {
            update.setWebhookSecret(secrets.encryptWebhookSecret(tenantId, request.getWebhookSecret()));
        }
        update.setStatus(upperOrDefault(request.getStatus() == null ? existing.getStatus() : request.getStatus(),
                SyncConstants.SOURCE_ACTIVE));
        idSourceMapper.updateById(update);
        // cronExpression、targetOrgId 与 targetAppId 由这一条语句写入，值与清空（SET NULL）都走它。
        // 只在真的与库里的值不同才发，常态更新不多一次数据库往返。
        boolean cronChanged = !Objects.equals(cron, trimToNull(existing.getCronExpression()));
        boolean targetOrgChanged = !Objects.equals(request.getTargetOrgId(), existing.getTargetOrgId());
        boolean targetAppChanged = !Objects.equals(targetAppId, existing.getTargetAppId());
        // dataTypes 支持清空回全同步，实体写不了 NULL，与 cron/targetOrg/targetApp 同样走 wrapper
        String dataTypesColumn = request.getDataTypes() == null
                ? trimToNull(existing.getDataTypes())
                : joinDataTypes(dataTypes);
        boolean dataTypesChanged = !Objects.equals(dataTypesColumn, trimToNull(existing.getDataTypes()));
        if (cronChanged || targetOrgChanged || targetAppChanged || dataTypesChanged) {
            idSourceMapper.update(null, new LambdaUpdateWrapper<IdSourceEntity>()
                    .eq(IdSourceEntity::getId, id)
                    .eq(IdSourceEntity::getTenantId, tenantId)
                    .set(cronChanged, IdSourceEntity::getCronExpression, cron)
                    .set(targetOrgChanged, IdSourceEntity::getTargetOrgId, request.getTargetOrgId())
                    .set(targetAppChanged, IdSourceEntity::getTargetAppId, targetAppId)
                    .set(dataTypesChanged, IdSourceEntity::getDataTypes, dataTypesColumn));
        }

        IdSourceEntity refreshed = requireOwned(tenantId, id);
        syncScheduler.refresh(refreshed);
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("type", type);
        detail.put("code", code);
        detail.put("direction", refreshed.getDirection());
        detail.put("cron", cron == null ? "" : cron);
        detail.put("scheduleArmed", syncScheduler.isArmed(id));
        detail.put("webhookSecretRotated", !secrets.isUnchangedSecret(request.getWebhookSecret()));
        audit(tenantId, "id_source.updated", AuditResult.SUCCESS, id, code, detail);
        publish(tenantId, "updated", refreshed);
        log.info("[sync] 身份源已更新 id={} code={} type={} tenantId={}", id, code, type, tenantId);
    }

    @Transactional(rollbackFor = Exception.class)
    public void changeStatus(Long tenantId, Long id, String status) {
        IdSourceEntity existing = requireOwned(tenantId, id);
        String next = upperOrDefault(status, SyncConstants.SOURCE_ACTIVE);
        if (!SyncConstants.SOURCE_ACTIVE.equals(next) && !SyncConstants.SOURCE_DISABLED.equals(next)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "身份源状态只允许 ACTIVE/DISABLED，当前值: " + status);
        }
        if (next.equalsIgnoreCase(orDefault(existing.getStatus(), SyncConstants.SOURCE_ACTIVE))) {
            // 幂等：重复停用不产生额外审计，也不重复刷新调度器
            return;
        }
        IdSourceEntity update = new IdSourceEntity();
        update.setId(id);
        update.setStatus(next);
        idSourceMapper.updateById(update);
        IdSourceEntity refreshed = requireOwned(tenantId, id);
        syncScheduler.refresh(refreshed);
        audit(tenantId, SyncConstants.SOURCE_ACTIVE.equals(next)
                        ? "id_source.enabled" : "id_source.disabled",
                AuditResult.SUCCESS, id, existing.getCode(),
                Map.of("from", orDefault(existing.getStatus(), SyncConstants.SOURCE_ACTIVE),
                        "to", next, "scheduleArmed", syncScheduler.isArmed(id)));
        publish(tenantId, SyncConstants.SOURCE_ACTIVE.equals(next) ? "enabled" : "disabled", refreshed);
        log.info("[sync] 身份源状态变更 id={} {} -> {} tenantId={}", id,
                existing.getStatus(), next, tenantId);
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long id) {
        IdSourceEntity existing = requireOwned(tenantId, id);
        Long runningJobId = runningJobIds(tenantId, List.of(id)).get(id);
        if (runningJobId != null) {
            throw new BizException(ErrorCode.CONFLICT, "该身份源正在同步中（任务 " + runningJobId
                    + "），请先取消同步再删除");
        }
        // 先解除触发器再删行：反过来的话，删行与解除之间的窗口里 cron 到点会拿到一个已删的身份源
        syncScheduler.disarm(id);
        int affected;
        try {
            // @TableLogic 让它成为逻辑删除；WHERE 里再带一次 tenant_id，
            // 不依赖 requireOwned 的前置检查（TOCTOU 窗口内行可能被换租户）
            affected = idSourceMapper.delete(new LambdaQueryWrapper<IdSourceEntity>()
                    .eq(IdSourceEntity::getId, id)
                    .eq(IdSourceEntity::getTenantId, tenantId));
        } catch (DuplicateKeyException e) {
            // uk_idsource_code 是 (tenant_id, code, deleted)：同一个 code 第二次逻辑删除会撞唯一键
            throw new BizException(ErrorCode.CONFLICT,
                    "编码为 " + existing.getCode() + " 的身份源此前已被删除并占用了唯一键 (tenant_id, code, deleted)，"
                            + "无法再次逻辑删除。请先彻底清理历史已删除记录，或改用其它编码", e);
        }
        if (affected == 0) {
            throw new BizException(ErrorCode.NOT_FOUND, "身份源不存在或已被删除: " + id);
        }
        audit(tenantId, "id_source.deleted", AuditResult.SUCCESS, id, existing.getCode(),
                Map.of("type", orDefault(existing.getType(), ""), "code", existing.getCode(),
                        "userLinks", countUserLinks(tenantId, id)));
        publish(tenantId, "deleted", existing);
        log.info("[sync] 身份源已删除 id={} code={} tenantId={}", id, existing.getCode(), tenantId);
    }

    // ============================== 连接测试 ==============================

    /**
     * 连通性自检。
     *
     * <p>两种用法：测已保存的身份源（只给 {@code id}），或保存前测未落库的配置
     * （给 {@code type} + {@code config}，可选 {@code mergeWithId} 用库里密文补齐回传掩码的凭据）。
     * 两条路径都调 {@link IdentitySourceConnector#testConnection}，与真实同步共用连接逻辑。</p>
     *
     * <p>失败<b>不抛异常</b>：连不上是连接测试的正常结果之一，返回结构化 {@link ConnectionTestVO}
     * 供前端展示原因与建议。只有请求本身非法（类型不支持、缺 id 又缺 config）才抛 {@link BizException}。</p>
     */
    public ConnectionTestVO test(Long tenantId, IdentitySourceTestRequest request) {
        Probe probe = resolveProbe(tenantId, request);
        IdentitySourceConnector connector = connectorRegistry.find(probe.type())
                .orElseThrow(() -> new BizException(ErrorCode.UNSUPPORTED,
                        "不支持的身份源类型: " + probe.type() + "，当前可用类型: "
                                + String.join("/", configValidator.supportedTypes())));
        long begin = System.currentTimeMillis();
        try {
            connector.testConnection(probe.config());
            long cost = System.currentTimeMillis() - begin;
            audit(tenantId, "id_source.connection_tested", AuditResult.SUCCESS,
                    probe.sourceId(), probe.code(),
                    Map.of("type", probe.type(), "durationMs", cost, "persisted", probe.sourceId() != null));
            log.info("[sync] 身份源连接测试通过 type={} sourceId={} tenantId={} cost={}ms",
                    probe.type(), probe.sourceId(), tenantId, cost);
            return ConnectionTestVO.success(probe.type(), probe.sourceId(), probe.code(), cost,
                    probe.type() + " 连接成功，凭据与地址均可用", Map.of());
        } catch (RuntimeException e) {
            long cost = System.currentTimeMillis() - begin;
            String errorType = classifyError(e);
            String message = DatabaseConnector.safeMessage(e);
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("errorType", errorType);
            details.put("exception", e.getClass().getName());
            if (e instanceof ConnectorException connectorException) {
                details.put("fatal", connectorException.isFatal());
            }
            if (e instanceof BizException biz) {
                details.put("errorCode", biz.getErrorCode().name());
            }
            audit(tenantId, "id_source.connection_tested", AuditResult.FAILURE,
                    probe.sourceId(), probe.code(),
                    Map.of("type", probe.type(), "durationMs", cost, "errorType", errorType,
                            "errorMessage", truncate(message, 512)));
            log.warn("[sync] 身份源连接测试失败 type={} sourceId={} tenantId={} errorType={}: {}",
                    probe.type(), probe.sourceId(), tenantId, errorType, message);
            return ConnectionTestVO.failure(probe.type(), probe.sourceId(), probe.code(), cost,
                    errorType, message, details, suggestionsFor(errorType));
        }
    }

    /**
     * 一次连接测试所需的全部输入。
     *
     * @param type     归一化后的类型
     * @param config   已解密、可直接交给连接器的配置（明文只在内存中，不出方法作用域之外）
     * @param sourceId 已保存身份源的 ID；测未落库配置时为 {@code null}
     * @param code     身份源编码；测未落库配置时为 {@code null}
     */
    private record Probe(String type, SourceConfig config, Long sourceId, String code) {
    }

    private Probe resolveProbe(Long tenantId, IdentitySourceTestRequest request) {
        boolean hasId = request.getId() != null;
        boolean hasInline = trimToNull(request.getType()) != null && request.getConfig() != null;
        if (!hasId && !hasInline) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "连接测试必须指定已保存的身份源 id，或同时给出 type 与 config");
        }
        if (hasId) {
            IdSourceEntity source = requireOwned(tenantId, request.getId());
            String type = configValidator.normalizeType(
                    trimToNull(request.getType()) == null ? source.getType() : request.getType());
            Map<String, Object> config = request.getConfig() == null
                    // 未提交 config：直接用库里那份。解密路径与 SyncEngine.toSourceConfig 一致
                    // （同一棵 JSON 树 + 同一套凭据键判定），因此「测试通过」与「同步能连上」不会分叉
                    ? JsonUtils.toMap(source.getConfig())
                    // 提交了 config：以提交的为准，回传掩码的凭据用库里已存的密文补齐
                    : secrets.mergeSecrets(request.getConfig(), JsonUtils.toMap(source.getConfig()));
            if (request.getConfig() != null) {
                configValidator.validate(type, config);
            }
            // 库里已有的 config 刻意不重新校验：历史行可能在契约收紧之前存入，
            // 拒绝测试会让运维失去诊断该身份源的手段。契约只在写入路径（create/update）强制生效。
            Map<String, Object> fieldMapping = request.getFieldMapping() != null
                    ? request.getFieldMapping()
                    : JsonUtils.toMap(source.getFieldMapping());
            return new Probe(type,
                    probeConfig(tenantId, type, config, fieldMapping, source.getId(), source.getCode(),
                            source.getSyncMode(), source.getDirection()),
                    source.getId(), source.getCode());
        }
        Long mergeWithId = request.getMergeWithId();
        String type = configValidator.normalizeType(request.getType());
        Map<String, Object> config = request.getConfig();
        Map<String, Object> fieldMapping = request.getFieldMapping();
        String code = null;
        if (mergeWithId != null) {
            IdSourceEntity base = requireOwned(tenantId, mergeWithId);
            config = secrets.mergeSecrets(config, JsonUtils.toMap(base.getConfig()));
            if (fieldMapping == null) {
                fieldMapping = JsonUtils.toMap(base.getFieldMapping());
            }
            code = base.getCode();
        }
        configValidator.validate(type, config);
        return new Probe(type,
                probeConfig(tenantId, type, config, fieldMapping, mergeWithId, code, null,
                        SyncConstants.DIRECTION_INBOUND),
                null, code);
    }

    /**
     * 组装一份仅供 {@code testConnection} 使用的 {@link SourceConfig}。
     *
     * <p>不复用 {@code SyncEngine.toSourceConfig}：那个方法只接受已落库的实体，保存前测试没有实体。
     * 缺省值与引擎一致（matchKeys 取 config 里的值或 {@link SyncConstants#DEFAULT_MATCH_KEYS}，
     * 凭据同样先解密再用），避免测试与真实同步对同一份配置解读不同。</p>
     *
     * <p>返回的 {@link SourceConfig} 内含明文凭据，只在 {@code testConnection} 调用期间存活，
     * 不写日志、不进审计明细、不返回前端。</p>
     */
    private SourceConfig probeConfig(Long tenantId, String type, Map<String, Object> rawConfig,
                                     Map<String, Object> fieldMapping, Long sourceId, String code,
                                     String syncMode, String direction) {
        Map<String, Object> config = secrets.decryptTree(rawConfig);
        Object watermark = config.get(SyncConstants.CONFIG_WATERMARK);
        return SourceConfig.builder()
                .sourceId(sourceId)
                .tenantId(tenantId)
                .code(code)
                .name(code)
                .type(type)
                .direction(upperOrDefault(direction, SyncConstants.DIRECTION_INBOUND))
                .syncMode(upperOrDefault(syncMode, SyncConstants.MODE_FULL))
                .conflictStrategy(SyncConstants.CONFLICT_SOURCE_WINS)
                .mergeFields(List.of())
                .matchKeys(readMatchKeys(config.get(SyncConstants.CONFIG_MATCH_KEYS)))
                .targetOrgId(null)
                .autoCreateUser(true)
                .autoDisableUser(true)
                .autoDeleteUser(false)
                .reversePushEnabled(false)
                .config(config)
                .fieldMapping(fieldMapping == null ? new LinkedHashMap<>() : fieldMapping)
                .reversePushConfig(new LinkedHashMap<>())
                .watermark(watermark == null ? null : String.valueOf(watermark))
                .build();
    }

    /** 与 {@code SyncEngine.readMatchKeys} 对齐：数组与逗号分隔字符串都接受，为空则用默认优先级。 */
    private List<String> readMatchKeys(Object value) {
        List<String> keys = new ArrayList<>();
        if (value instanceof List<?> list) {
            for (Object item : list) {
                if (item != null && !String.valueOf(item).isBlank()) {
                    keys.add(String.valueOf(item).trim());
                }
            }
        } else if (value instanceof String text && !text.isBlank()) {
            for (String part : text.split(",")) {
                if (!part.isBlank()) {
                    keys.add(part.trim());
                }
            }
        }
        return keys.isEmpty() ? SyncConstants.DEFAULT_MATCH_KEYS : keys;
    }

    private String classifyError(Throwable t) {
        String text = (t.getMessage() == null ? "" : t.getMessage()).toLowerCase(Locale.ROOT);
        if (containsAny(text, "timeout", "timed out", "read timed", "connect timed", "超时")) {
            return "TIMEOUT";
        }
        if (containsAny(text, "credential", "unauthorized", "forbidden", "authentication", "auth failed",
                "invalid password", "invalid_grant", "appsecret", "corpsecret", "access token",
                "认证", "凭据", "口令", "密码", "401", "403")) {
            return "AUTH_FAILED";
        }
        if (t instanceof BizException biz && biz.getErrorCode() == ErrorCode.UNSUPPORTED) {
            return "UNSUPPORTED";
        }
        if (t instanceof ConnectorException
                || (t instanceof BizException biz && biz.getErrorCode() == ErrorCode.ID_SOURCE_CONNECT_FAILED)) {
            return "CONNECT_FAILED";
        }
        return "UNKNOWN";
    }

    private List<String> suggestionsFor(String errorType) {
        return switch (errorType) {
            case "TIMEOUT" -> List.of(
                    "适当调大 config.connectTimeoutMs 与 config.readTimeoutMs",
                    "确认源系统当前负载、限流策略与网络时延",
                    "跨公网访问时优先使用内网地址或专线");
            case "AUTH_FAILED" -> List.of(
                    "核对绑定账号口令 / AppKey+AppSecret / CorpId+CorpSecret 是否正确且未过期",
                    "确认该凭据具备读取用户与部门目录的最小权限",
                    "详情页里凭据显示为 ******，如需更换请重新填写完整值后保存");
            case "UNSUPPORTED" -> List.of(
                    "当前进程未注册该类型的连接器，请确认部署版本与组件扫描范围",
                    "调用 GET /api/v1/identity-sources/types 查看实际可用的类型清单");
            case "CONNECT_FAILED" -> List.of(
                    "确认地址与端口可达（DNS、防火墙、安全组）",
                    "确认协议前缀正确：ldap:// 与 ldaps:// 不可混用，http:// 与 https:// 同理",
                    "使用自签证书时确认信任链，或在 config 中显式开启相应的放宽选项");
            default -> List.of("查看服务端日志中 [sync] 前缀的完整堆栈以定位根因");
        };
    }

    private boolean containsAny(String text, String... needles) {
        for (String needle : needles) {
            if (text.contains(needle)) {
                return true;
            }
        }
        return false;
    }

    // ============================== 类型元数据 ==============================

    /**
     * 全部身份源类型的元数据。
     *
     * <p>以 DDL 声明的类型为基准逐个查连接器契约；进程里注册了但 DDL 没声明的类型也一并返回，
     * 保证「代码能做的」与「界面能选的」一致。</p>
     */
    public List<SourceTypeVO> types() {
        Map<String, SourceTypeVO> result = new LinkedHashMap<>();
        for (String type : DECLARED_TYPES) {
            SourceConfigValidator.TypeContract contract = configValidator.contract(type);
            result.put(type, contract.capabilities() == null
                    ? SourceTypeVO.unavailable(type)
                    : SourceTypeVO.from(contract));
        }
        for (SourceConfigValidator.TypeContract contract : configValidator.contracts()) {
            result.putIfAbsent(contract.type(), SourceTypeVO.from(contract));
        }
        List<SourceTypeVO> sorted = new ArrayList<>(result.size());
        for (String type : new TreeSet<>(result.keySet())) {
            sorted.add(result.get(type));
        }
        return sorted;
    }

    // ============================== 调度可见性 ==============================

    /**
     * 某身份源的定时同步注册行（{@code nxi_scheduled_job}）。
     *
     * <p>行不存在返回 {@code null}：表示这个身份源从未配过 cron，与「配过但被解除」
     * （行存在、{@code enabled=false}）是两种不同的运维状态，不能混为一谈。</p>
     */
    public ScheduledJobVO schedule(Long tenantId, Long id) {
        IdSourceEntity source = requireOwned(tenantId, id);
        SyncScheduledJobEntity row = scheduledJobMapper.selectOne(
                new LambdaQueryWrapper<SyncScheduledJobEntity>()
                        .eq(SyncScheduledJobEntity::getTenantId, tenantId)
                        .eq(SyncScheduledJobEntity::getJobType, SyncScheduler.JOB_TYPE_ID_SOURCE_SYNC)
                        .eq(SyncScheduledJobEntity::getTargetId, id)
                        .orderByDesc(SyncScheduledJobEntity::getId)
                        .last("LIMIT 1"));
        if (row == null) {
            return null;
        }
        ScheduledJobVO vo = ScheduledJobVO.from(row);
        vo.setSourceCode(source.getCode());
        vo.setSourceName(source.getName());
        vo.setArmed(syncScheduler.isArmed(id));
        return vo;
    }

    // ============================== 内部工具 ==============================

    private IdentitySourceVO toVO(IdSourceEntity source, Long runningJobId, LocalDateTime nextRunAt) {
        ConnectorCapabilities capabilities = connectorRegistry.find(orDefault(source.getType(), ""))
                .map(IdentitySourceConnector::capabilities)
                .orElse(null);
        IdentitySourceVO vo = IdentitySourceVO.from(source,
                secrets.maskTree(JsonUtils.toMap(source.getConfig())),
                secrets.maskTree(JsonUtils.toMap(source.getReversePushConfig())),
                ConnectorCapabilityVO.from(capabilities));
        vo.setScheduleArmed(syncScheduler.isArmed(source.getId()));
        vo.setNextRunAt(nextRunAt);
        vo.setSyncing(runningJobId != null);
        vo.setRunningJobId(runningJobId);
        return vo;
    }

    /**
     * 批量查「哪些身份源正在同步」，返回 sourceId → 最新的 RUNNING 任务 ID。
     *
     * <p>只看 {@code nxi_sync_job} 的 RUNNING 行、不查 Redis 锁：真正阻止并发的是
     * {@code SyncEngine} 里的 {@code SyncLock}，这里只负责展示与禁用按钮。</p>
     *
     * <p>但必须带 {@link SyncConstants#JOB_STALE_TOLERANCE} 窗口：{@code kill -9}、OOM Killer、
     * 容器被强制回收都不会执行 {@code finally}，{@code nxi_sync_job} 会留下一行永远 RUNNING 的记录，
     * 而它的 Redis 锁 30 分钟后就过期了。不卡这个窗口的话，身份源会永久显示「同步中」，
     * 删除操作也会因为 {@code syncing=true} 被永久拦住 —— 一个已经没人执行的残留行不该有这个权利。
     * 超期行会在下次触发同步时由 {@code SyncJobService.reconcileStaleJobs} 改判为 FAILED。</p>
     */
    private Map<Long, Long> runningJobIds(Long tenantId, List<Long> sourceIds) {
        if (sourceIds == null || sourceIds.isEmpty()) {
            return Map.of();
        }
        LocalDateTime cutoff = LocalDateTime.now().minus(SyncConstants.JOB_STALE_TOLERANCE);
        List<SyncJobEntity> jobs = syncJobMapper.selectList(new LambdaQueryWrapper<SyncJobEntity>()
                .eq(SyncJobEntity::getTenantId, tenantId)
                .eq(SyncJobEntity::getStatus, SyncConstants.JOB_RUNNING)
                .in(SyncJobEntity::getIdSourceId, sourceIds)
                .ge(SyncJobEntity::getStartedAt, cutoff)
                .orderByAsc(SyncJobEntity::getId));
        Map<Long, Long> result = new LinkedHashMap<>();
        for (SyncJobEntity job : jobs) {
            result.put(job.getIdSourceId(), job.getId());
        }
        return result;
    }

    /** 本源写了多少条绑定。只统计 {@code ID_SOURCE}，否则同租户里数值撞上本源 id 的上游登录关联会被算进来。 */
    private long countUserLinks(Long tenantId, Long sourceId) {
        Long count = userLinkMapper.selectCount(new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getTenantId, tenantId)
                .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_ID_SOURCE)
                .eq(UserLinkEntity::getProviderId, sourceId));
        return count == null ? 0L : count;
    }

    /**
     * 改类型的护栏。
     *
     * <p>{@code nxi_user_link} 以 {@code (tenant_id, provider_kind, provider_id, open_id)} 定位绑定关系，
     * 而 {@code open_id} 的语义完全由类型决定（LDAP 的 entryUUID、钉钉的 userid、SCIM 的 id…）。
     * 已经产生过绑定还改类型，等于把所有历史 open_id 按新类型的规则重新解读，
     * 下一轮同步会大面积误判「新用户」并重复建号。因此有绑定时直接拒绝。</p>
     *
     * <p>统计必须同时带 {@code provider_kind} 与 {@code provider_type}：少了前者会把上游登录
     * 写在该数值上的联邦绑定算成本源的绑定，从而错误拒绝一个本来可以改类型的身份源；
     * 少了后者则会在上一个同类型的身份源（或上游）占用同一数值时误报条数。</p>
     */
    private void guardTypeChange(Long tenantId, IdSourceEntity existing, String newType) {
        Long links = userLinkMapper.selectCount(new LambdaQueryWrapper<UserLinkEntity>()
                .eq(UserLinkEntity::getTenantId, tenantId)
                .eq(UserLinkEntity::getProviderKind, UserLinkEntity.KIND_ID_SOURCE)
                .eq(UserLinkEntity::getProviderId, existing.getId())
                .eq(UserLinkEntity::getProviderType, orDefault(existing.getType(), "").toUpperCase(Locale.ROOT)));
        if (links != null && links > 0) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "该身份源已产生 " + links + " 条账号绑定，不允许把类型从 " + existing.getType()
                            + " 改为 " + newType + "（open_id 的语义随类型变化，改类型会让历史绑定被误读）。"
                            + "请新建一个 " + newType + " 身份源，同步确认无误后再删除旧的");
        }
        log.warn("[sync] 身份源类型变更 id={} {} -> {}（尚无账号绑定，允许）",
                existing.getId(), existing.getType(), newType);
    }

    /**
     * 方向缺省与能力校验。
     *
     * <p>{@code OUTBOUND} 与 {@code BIDIRECTIONAL} 都要求连接器 {@code capabilities().push()} 为真；
     * 声明了推送但连接器不支持，会在真正推送时才失败，因此在保存时就拦下。
     * 报错文案指明缺的是哪一项能力，而不是笼统地要求管理员「改成 INBOUND」——
     * 可能是选错了类型，也可能是这个类型的连接器尚未实现推送。</p>
     *
     * <p>这里只看连接器能力，不看 {@code reversePushEnabled} 开关：方向与开关是两个独立的意图，
     * 「选了双向但还没填推送目标」是配置过程中的正常中间态，运行期由
     * {@code SyncEngine.requirePushCapability} 给出可操作的拒绝。</p>
     */
    private String resolveDirection(String type, String direction) {
        String resolved = upperOrDefault(direction, SyncConstants.DIRECTION_INBOUND);
        if (!SyncConstants.DIRECTION_INBOUND.equals(resolved)
                && !SyncConstants.DIRECTION_OUTBOUND.equals(resolved)
                && !SyncConstants.DIRECTION_BIDIRECTIONAL.equals(resolved)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "同步方向只允许 INBOUND/OUTBOUND/BIDIRECTIONAL，当前值: " + direction);
        }
        if (SyncConstants.DIRECTION_OUTBOUND.equals(resolved)
                || SyncConstants.DIRECTION_BIDIRECTIONAL.equals(resolved)) {
            ConnectorCapabilities capabilities = connectorRegistry.find(type)
                    .map(IdentitySourceConnector::capabilities)
                    .orElse(null);
            if (capabilities == null) {
                throw new BizException(ErrorCode.BAD_REQUEST, type + " 连接器当前未注册，"
                        + "无法使用 " + resolved + " 方向；请改为 INBOUND，或等待该类型连接器可用");
            }
            if (!capabilities.push()) {
                throw new BizException(ErrorCode.BAD_REQUEST, type + " 连接器缺少 push（反向推送）能力，"
                        + "无法使用 " + resolved + " 方向；请改为 INBOUND");
            }
        }
        return resolved;
    }

    /**
     * 同步模式缺省与能力校验：连接器不支持增量时不接受 INCREMENTAL，
     * 否则引擎会在 {@code resolveMode} 里静默降级成全量，租户以为在做增量、实际每轮都全量拉。
     */
    private String resolveSyncMode(String type, String syncMode) {
        String resolved = upperOrDefault(syncMode, SyncConstants.MODE_FULL);
        if (!SyncConstants.MODE_FULL.equals(resolved) && !SyncConstants.MODE_INCREMENTAL.equals(resolved)
                && !SyncConstants.MODE_REALTIME.equals(resolved)) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "同步模式只允许 FULL/INCREMENTAL/REALTIME，当前值: " + syncMode);
        }
        if (SyncConstants.MODE_INCREMENTAL.equals(resolved) || SyncConstants.MODE_REALTIME.equals(resolved)) {
            ConnectorCapabilities capabilities = connectorRegistry.find(type)
                    .map(IdentitySourceConnector::capabilities)
                    .orElse(null);
            if (capabilities == null || !capabilities.incremental()) {
                throw new BizException(ErrorCode.BAD_REQUEST, type + " 连接器不支持增量同步，"
                        + "请使用 FULL 模式");
            }
        }
        return resolved;
    }

    /**
     * 保存期的落地组织闸门：非空就必须存在且属于本租户。
     *
     * <p>与 {@code UpstreamIdpService.checkTargetOrg} 同一个口径，但<b>不设</b>「没开自动建号就放过」
     * 的豁免 —— 那一侧的 targetOrgId 只在 JIT 建号时使用，这里的用途更宽：
     * {@code SyncEngine.applyUser} 在源用户没有可解析部门时把它当 {@code primaryOrgId} 传下去，
     * 而 {@code UserService} 对<b>新建与已存在</b>的用户都会 {@code requireOrg}；
     * 出站方向的 {@code OutboundUserSelector} 还用它圈定推送范围。
     * 组织不存在时不会当场报错，而是让整轮同步逐个用户失败，原因只落在同步明细里。</p>
     *
     * <p>{@code targetOrgId} 为 null 是合法状态（解绑落地组织），不得校验成「必填」。</p>
     */
    private void checkTargetOrg(Long tenantId, Long targetOrgId) {
        if (targetOrgId == null) {
            return;
        }
        orgService.requireOrg(tenantId, targetOrgId);
    }

    /**
     * 保存期的落地应用闸门：非空就必须存在且属于本租户。
     *
     * <p>{@code targetAppId} 为 null 是合法状态，含义是「落进 IAM 平台自身的命名空间
     * （{@code app_id = 0}）」，与 {@code targetOrgId} 为 null 表示挂到租户根组织是同一类可选配置。
     * {@link #normalizeTargetAppId} 已经把显式的 {@code 0} 折成 null，
     * 所以这里看到的非空值一定指向一个真实的应用行。</p>
     *
     * <p>不设这道闸门的话，写错的应用 ID 不会当场报错：角色与权限点会带着一个不存在的
     * {@code app_id} 落库，控制台按应用筛选时永远看不见它们，而
     * {@code RoleService.replaceBindings} 的跨档守卫随后会拒绝给这些角色绑定任何平台权限点 ——
     * 「同步成功了，但谁也改不动」。</p>
     */
    private void checkTargetApp(Long tenantId, Long targetAppId) {
        if (targetAppId == null) {
            return;
        }
        if (targetAppId <= 0) {
            throw new BizException(ErrorCode.BAD_REQUEST, "落地应用 ID 必须是正整数，留空表示平台级");
        }
        AppEntity app = appMapper.selectOne(new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getId, targetAppId)
                .eq(AppEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (app == null) {
            throw new BizException(ErrorCode.APP_NOT_FOUND, "应用不存在或不属于本租户: " + targetAppId);
        }
    }

    /**
     * 把显式的 {@code 0} 折成 null。{@code AppScopes.PLATFORM_APP_ID} 就是 0，
     * 而 {@code nxi_app} 里永远不会有 {@code id = 0} 的行（自增从 1 起），
     * 所以 0 只是「平台级」的另一种写法。库里只留 null 这一种表示：
     * 否则同一个含义有两种存法，详情回显、按应用筛选与唯一性判断都得两边都认。
     */
    static Long normalizeTargetAppId(Long appId) {
        return appId == null || appId == 0L ? null : appId;
    }

    /**
     * 保存期的字段词表闸门：{@code fieldMapping} 的目标与 {@code mergeFields} 的字段名。
     *
     * <p>两个入参都允许为 null（更新时不传即「不修改」），因此只在确实有内容时校验；
     * 库里早于这道闸门存下的旧配置不会被重新校验，否则运维连打开详情页修改其它字段都无法完成。</p>
     */
    void validateFieldVocabulary(Long tenantId, Map<String, Object> fieldMapping, List<String> mergeFields) {
        validateMappingTargets(tenantId, fieldMapping);
        if (mergeFields != null) {
            // 校验归一化之后的那份：写进 merge_fields 列的就是它，
            // 校验原始入参会把「填了一个空串」报成非法，而实际上它会被 normalizeList 直接丢掉
            fieldCatalog.requireSupported(MergeFieldProvider.USAGE, tenantId,
                    normalizeList(mergeFields), "同步合并字段");
        }
    }

    /**
     * 校验映射目标。
     *
     * <p>不复用 {@code requireSupported} 的通用文案：{@code FieldMapper.map} 的 default 分支会把
     * 认不出的目标当成扩展属性键写进 {@code nxi_user.attributes}，配置因此「保存成功、看着也生效」，
     * 真正的报错要等到同步那一行用户时才以「未定义的扩展字段」出现。报错必须把这条因果链说出来，
     * 否则管理员会去查扩展字段定义，而不是查映射目标的拼写。</p>
     */
    private void validateMappingTargets(Long tenantId, Map<String, Object> fieldMapping) {
        if (fieldMapping == null || fieldMapping.isEmpty()) {
            return;
        }
        // 复用 FieldMapper 自己的解析器：fieldMapping 有四种被接受的 JSON 形态，
        // 在这里另写一份解析，等于让「校验看到的规则」与「运行时生效的规则」有机会不一致
        Set<String> targets = new LinkedHashSet<>();
        for (FieldMappingRule rule : fieldMapper.parseRules(fieldMapping)) {
            String target = rule.getTargetField() == null ? null : rule.getTargetField().trim();
            if (target != null && !target.isEmpty()) {
                targets.add(target);
            }
        }
        if (targets.isEmpty()) {
            return;
        }
        Set<String> supported = fieldCatalog.names(SyncTargetFieldProvider.USAGE, tenantId);
        Set<String> unknownTargets = new LinkedHashSet<>();
        Set<String> unknownAttributes = new LinkedHashSet<>();
        for (String target : targets) {
            if (supported.contains(target)) {
                continue;
            }
            if (target.startsWith(FieldMapper.ATTRIBUTES_PREFIX)) {
                unknownAttributes.add(target.substring(FieldMapper.ATTRIBUTES_PREFIX.length()));
            } else {
                unknownTargets.add(target);
            }
        }
        if (!unknownTargets.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "字段映射目标 " + unknownTargets + " 不是 FieldMapper 支持的 IAM 字段，"
                            + "将被作为扩展属性键写入 nxi_user.attributes，"
                            + "配置保存成功但同步该用户时以「未定义的扩展字段」失败。"
                            + "可用取值 " + supported + "；写入扩展属性请使用 "
                            + FieldMapper.ATTRIBUTES_PREFIX + "<字段键> 前缀形式");
        }
        if (!unknownAttributes.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "字段映射目标里的扩展属性 " + unknownAttributes + " 在本租户没有定义或已停用，"
                            + "同步该用户时会以「未定义的扩展字段」或「扩展字段已停用」失败；"
                            + "本租户启用中的扩展属性键 " + knownAttributeKeys(supported)
                            + "，请先在「用户扩展字段」里建好再映射；"
                            + "如果这个键确实定义过，请勾选「包含已停用」确认它是不是被停用了（停用只冻结写入，不删数据，恢复即重新可用）");
        }
    }

    /** 从目录里反查本租户可用的扩展属性键，避免为了拼一条报错再查一次库。 */
    private List<String> knownAttributeKeys(Set<String> supported) {
        List<String> keys = new ArrayList<>();
        for (String name : supported) {
            if (name.startsWith(FieldMapper.ATTRIBUTES_PREFIX)) {
                keys.add(name.substring(FieldMapper.ATTRIBUTES_PREFIX.length()));
            }
        }
        return keys;
    }

    private String requireCron(String cronExpression) {
        String cron = SyncScheduler.requireValidCron(cronExpression);
        if (cron != null && cron.length() > CRON_MAX) {
            throw new BizException(ErrorCode.BAD_REQUEST, "cron 表达式最长 " + CRON_MAX + " 字符");
        }
        return cron;
    }

    private boolean codeExists(Long tenantId, String code, Long excludeId) {
        if (code == null || code.length() > CODE_MAX) {
            throw new BizException(ErrorCode.BAD_REQUEST, "身份源编码最长 " + CODE_MAX + " 字符");
        }
        // 对齐 uk_idsource_code (tenant_id, code, deleted)：同租户内 code 唯一
        Long count = idSourceMapper.selectCount(new LambdaQueryWrapper<IdSourceEntity>()
                .eq(IdSourceEntity::getTenantId, tenantId)
                .eq(IdSourceEntity::getCode, code)
                .ne(excludeId != null, IdSourceEntity::getId, excludeId));
        return count != null && count > 0;
    }

    /** JSON 落库前统一序列化；{@code JsonUtils.toJson} 失败返回 null，而相关列多为 NOT NULL。 */
    private String writeJson(Object value, String field) {
        String json = JsonUtils.toJson(value);
        if (json == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, field + " 无法序列化为 JSON，请检查取值类型");
        }
        return json;
    }

    private List<String> normalizeList(List<String> values) {
        List<String> result = new ArrayList<>();
        for (String value : values) {
            if (value != null && !value.isBlank() && !result.contains(value.trim())) {
                result.add(value.trim());
            }
        }
        return result;
    }

    private Integer toFlag(Boolean value, boolean defaultValue) {
        return (value == null ? defaultValue : value) ? 1 : 0;
    }

    private boolean flag(Integer value, boolean defaultValue) {
        return value == null ? defaultValue : value != 0;
    }

    private void audit(Long tenantId, String eventType, AuditResult result, Long targetId, String targetName,
                       Map<String, Object> detail) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.SYNC)
                .eventType(eventType)
                .action(eventType.substring(eventType.indexOf('.') + 1))
                .result(result)
                .severity(result == AuditResult.SUCCESS ? AuditSeverity.INFO : AuditSeverity.WARN)
                .targetType("ID_SOURCE")
                .targetId(targetId == null ? null : String.valueOf(targetId))
                .targetName(targetName)
                .resource("identity-sources")
                .occurredAt(LocalDateTime.now())
                .build();
        if (detail != null) {
            detail.forEach(event::addDetail);
        }
        auditService.record(event);
    }

    /**
     * 发布身份源变更事件。
     *
     * <p>{@code IdentityEvents} 里没有 {@code id_source.*} 常量（该文件不在本模块的可改范围内），
     * 因此复用 {@link IdentityEvents#CONFIG_CHANGED} 并在载荷里用 {@code resource} 区分——
     * Webhook 订阅方按 {@code eventType} + {@code data.resource} 过滤即可，语义不丢失。</p>
     */
    private void publish(Long tenantId, String action, IdSourceEntity source) {
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.CONFIG_CHANGED, tenantId)
                .with("resource", "id_source")
                .with("action", action)
                .with("sourceId", source.getId())
                .with("sourceCode", source.getCode())
                .with("sourceType", source.getType())
                .with("direction", source.getDirection())
                .with("status", source.getStatus())
                .with("cronExpression", source.getCronExpression()));
    }

    private String upperOrDefault(String value, String defaultValue) {
        return value == null || value.isBlank() ? defaultValue : value.trim().toUpperCase(Locale.ROOT);
    }

    private String upperOrNull(String value) {
        return value == null || value.isBlank() ? null : value.trim().toUpperCase(Locale.ROOT);
    }

    private String trimToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private String orDefault(String value, String defaultValue) {
        return value == null || value.isBlank() ? defaultValue : value;
    }

    private String truncate(String value, int max) {
        if (value == null) {
            return null;
        }
        return value.length() <= max ? value : value.substring(0, max);
    }

    /**
     * 把请求里的数据分类整理成规范化集合：去空白、大写、去重（保留首次出现顺序）。
     * 非法取值不在这拦，交给 {@code SourceConfigValidator.validateDataTypes} 统一报错，
     * 避免词表在两处重复定义。
     */
    private Set<String> normalizeDataTypeSet(List<String> raw) {
        if (raw == null) {
            return new LinkedHashSet<>();
        }
        Set<String> result = new LinkedHashSet<>();
        for (String item : raw) {
            if (item != null && !item.isBlank()) {
                result.add(item.trim().toUpperCase(Locale.ROOT));
            }
        }
        return result;
    }

    /** 规范化集合 → 逗号串落库；空集写 {@code NULL}，语义是「不按分类过滤、沿用连接器能力全跑」。 */
    private String joinDataTypes(Set<String> dataTypes) {
        return dataTypes == null || dataTypes.isEmpty() ? null : String.join(",", dataTypes);
    }

    /** {@code data_types} 逗号串 → 列表，供更新时回读库里现值参与校验。 */
    private List<String> csvToList(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        List<String> result = new ArrayList<>();
        for (String part : raw.split(",")) {
            if (!part.isBlank()) {
                result.add(part.trim());
            }
        }
        return result;
    }
}
