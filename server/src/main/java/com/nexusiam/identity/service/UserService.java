package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.authz.support.SubjectTypes;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.event.IdentityEvents;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.dto.ImportResult;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.identity.dto.UserQuery;
import com.nexusiam.identity.dto.UserUpdateRequest;
import com.nexusiam.identity.dto.UserVO;
import com.nexusiam.identity.entity.GroupMemberEntity;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.PasswordPolicyEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.spi.UserWritePort;
import com.nexusiam.identity.support.UserStatusFlow;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVPrinter;
import org.apache.commons.csv.CSVRecord;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

@Slf4j
@Service
@RequiredArgsConstructor
public class UserService {

    /**
     * CSV 导入认得的表头名（snake_case），顺序即导入模板里的列顺序。不在清单里的表头会被
     * {@link #importRow} 当成扩展属性键收进 {@code nxi_user.attributes}，随后在
     * {@code UserAttributeService.validate} 里以「未定义的扩展字段」失败；表头整份文件共用，
     * 因此<b>每一行都失败</b>，这是导入模板下载接口存在的理由。
     */
    public static final List<String> IMPORT_BASE_COLUMNS = List.of(
            "username", "email", "mobile", "mobile_country_code", "nickname", "display_name",
            "real_name", "gender", "birth_date", "employee_no", "job_title", "hire_date",
            "user_type", "status", "org_code", "initial_password", "remark",
            "password_hash", "password_algorithm", "password_salt");

    /**
     * {@link #updateFromSource} 在 FIELD_MERGE 策略下真正会读的合并字段名，顺序即下拉框顺序。
     * 未登记的名字<b>永远不会被合并</b>，且不报错、不记日志。本清单必须与下面的
     * {@code allowed(mergeFields, …)} 调用逐项对齐（{@code FieldVocabularyDriftTest} 扫源码核对），
     * 并一路通到 {@code UserUpsertRequest}：只在 {@code FieldMapper.SUPPORTED_TARGETS} 里而写入口
     * 缺字段，值会在写入口断掉（如 avatar 只落进 {@code nxi_user_link.avatar}）。
     * {@code uuid} 是<b>唯一刻意缺席</b>的名字——它在映射下拉框里选得到，但只在新建用户时落库：
     * uuid 是跨系统关联的锚点，改写它等于把一个人的历史数据搬给另一个人。</p>
     */
    public static final Set<String> MERGE_FIELDS = Collections.unmodifiableSet(new LinkedHashSet<>(List.of(
            "email", "mobile", "nickname", "displayName", "realName", "avatar", "employeeNo", "jobTitle",
            "hireDate", "locale", "userType", "status", "attributes", "primaryOrgId", "orgIds")));

    /** {@code nxi_user.uuid} 的列宽，与 {@code 01_core_identity.sql} 里的 {@code VARCHAR(32)} 对齐。 */
    public static final int UUID_MAX_LENGTH = 32;

    /**
     * 本人自助维护联系方式与头像时各列的宽度上限，与 {@code 01_core_identity.sql} 对齐。
     * 必须在落库<b>之前</b>拒绝超长值：MySQL 非严格模式会静默截断，截断后的邮箱使后续验证邮件
     * 全部无法发送，且界面不显示该列已损坏。
     */
    public static final int EMAIL_MAX_LENGTH = 128;
    public static final int MOBILE_MAX_LENGTH = 32;
    public static final int COUNTRY_CODE_MAX_LENGTH = 8;
    public static final int AVATAR_MAX_LENGTH = 512;

    /**
     * {@code nxi_user} 里<b>允许被清空</b>的列，即 {@link #userClearWrapper} 认得的全部字段名。
     * MyBatis-Plus 全局 NOT_NULL 更新策略让 {@code updateById} 忽略 {@code null} 赋值，清空列
     * 只能由显式 {@code SET ... = NULL} 的 UpdateWrapper 完成。本词表是那条语句的唯一判据，由控制台
     * 编辑表单、CSV 导入、身份源同步三处共用。刻意排除的列及理由：</p>
     * <ul>
     *   <li>{@code locale}/{@code userType}/{@code mobileCountryCode}/{@code status}：DDL 为
     *       {@code NOT NULL DEFAULT …}，写 NULL 报错，只能改回默认值。</li>
     *   <li>{@code primaryOrgId}：由 {@link #bindOrgs} 与 {@code userMapper.clearPrimaryOrg} 处置；
     *       在此重复管理会互相覆盖，并绕过 {@code nxi_user_org.primary_flag} 造成两表不一致。</li>
     *   <li>{@code attributes}：走 {@code attributeService.merge}，清空得到 {@code "{}"} 而非 null。</li>
     *   <li>{@code uuid}：DDL 为 {@code NOT NULL}，只在创建时写一次，是跨系统关联与 OIDC {@code sub}
     *       的取值来源。{@code ClearableVocabularyDriftTest} 按「真实可空的列」逐项核对。</li>
     *   <li>{@code passwordChangedAt}/{@code lockedUntil} 等生命周期列：各有专门的状态流转方法。</li>
     * </ul>
     */
    public static final Set<String> CLEARABLE_USER_FIELDS = Collections.unmodifiableSet(new LinkedHashSet<>(List.of(
            "email", "mobile", "nickname", "displayName", "realName", "avatar", "gender", "birthDate",
            "timezone", "employeeNo", "jobTitle", "hireDate", "leaveDate", "remark")));

    /**
     * 控制台「编辑用户」表单中可清空的字段：表单渲染出的每一列都是权威来源，输入框留空即
     * 表示清除该值。CSV 导入相反，文件中不存在的列必须原样保留。
     * <b>{@code avatar} 被排除</b>：{@code console/src/pages/identity/UsersPage.tsx} 的编辑表单
     * 不渲染头像输入，提交的 {@code avatar} 恒为 null；视为权威留空会使管理员每次修改备注都
     * 清除用户自行上传或身份源同步的头像。{@code UserServiceFormFieldsTest} 扫描前端 {@code fields}
     * 清单核对：表单已渲染而此处未同步时该列清空静默失效；表单未渲染而此处列入时该列每次编辑被误清。</p>
     */
    public static final Set<String> FORM_CLEARABLE_FIELDS = without(CLEARABLE_USER_FIELDS, "avatar");

    private static Set<String> without(Set<String> all, String... excluded) {
        Set<String> result = new LinkedHashSet<>(all);
        for (String name : excluded) {
            if (!result.remove(name)) {
                // 排除清单里的名字不在词表里，说明词表已改而这里没跟上，不能静默忽略
                throw new IllegalStateException("CLEARABLE_USER_FIELDS 里没有要排除的字段: " + name);
            }
        }
        return Collections.unmodifiableSet(result);
    }

    /**
     * CSV 表头（snake_case）到可清空字段名（camelCase）的对照，即
     * {@link #IMPORT_BASE_COLUMNS} ∩ {@link #CLEARABLE_USER_FIELDS}。用于区分报文相同而处置相反的
     * 两种情况：表头中<b>没有</b>该列（不在 map 中）表示文件未提供该列，本地值原样保留；表头中<b>有</b>
     * 该列而单元格为空，才表示需要清空。由上述两份词表推导，不另维护字面量，避免第三份词表不一致导致某列
     * 清空静默失效。包可见以便同包测试固定推导结果与 {@code camelOf}。
     */
    static final Map<String, String> CLEARABLE_FIELD_BY_HEADER = clearableFieldByHeader();

    private static Map<String, String> clearableFieldByHeader() {
        Map<String, String> byHeader = new LinkedHashMap<>();
        for (String header : IMPORT_BASE_COLUMNS) {
            String field = camelOf(header);
            if (CLEARABLE_USER_FIELDS.contains(field)) {
                byHeader.put(header, field);
            }
        }
        return Collections.unmodifiableMap(byHeader);
    }

    /** {@code display_name} → {@code displayName}；不含下划线的原样返回。 */
    private static String camelOf(String snake) {
        if (snake.indexOf('_') < 0) {
            return snake;
        }
        StringBuilder camel = new StringBuilder(snake.length());
        boolean upperNext = false;
        for (int i = 0; i < snake.length(); i++) {
            char c = snake.charAt(i);
            if (c == '_') {
                upperNext = true;
            } else if (upperNext) {
                camel.append(Character.toUpperCase(c));
                upperNext = false;
            } else {
                camel.append(c);
            }
        }
        return camel.toString();
    }

    private final UserMapper userMapper;
    private final UserOrgMapper userOrgMapper;
    private final OrgMapper orgMapper;
    private final GroupMemberMapper groupMemberMapper;
    private final OrgService orgService;
    private final UserAttributeService attributeService;
    private final PasswordService passwordService;
    private final PasswordPolicyService policyService;
    private final TenantService tenantService;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;
    private final TransactionTemplate transactionTemplate;
    private final SubjectRoleService subjectRoleService;
    private final AuthzCacheInvalidator authzCacheInvalidator;

    // ============================== 查询 ==============================

    public UserEntity requireUser(Long tenantId, Long userId) {
        UserEntity user = userId == null ? null : userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getId, userId)
                .eq(UserEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (user == null) {
            throw new BizException(ErrorCode.USER_NOT_FOUND, "用户不存在: " + userId);
        }
        return user;
    }

    public UserEntity findByUsername(Long tenantId, String username) {
        return userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getTenantId, tenantId)
                .eq(UserEntity::getUsername, username)
                .last("LIMIT 1"));
    }

    public UserVO get(Long tenantId, Long userId, boolean unmasked) {
        UserEntity user = requireUser(tenantId, userId);
        boolean allowUnmasked = unmasked && canViewUnmasked(userId);
        Map<String, Object> attrs = JsonUtils.toMap(user.getAttributes());
        if (allowUnmasked) {
            auditUnmaskedRead(tenantId, user, attrs);
        }
        UserVO vo = UserVO.from(user);
        vo.setPrimaryOrgName(user.getPrimaryOrgId() == null
                ? null : orgNameMap(tenantId, List.of(user)).get(user.getPrimaryOrgId()));
        vo.setAttributes(attributeService.maskAttributes(tenantId, attrs, allowUnmasked));
        return vo;
    }

    /**
     * 还原脱敏字段的每一次读取都必须在哈希链上留痕。{@code unmasked=true} 是把 {@code masked=1} 的
     * 身份证号、银行卡号一类字段从 {@code 3****8} 还原为原值的唯一开关，因此操作者、时刻与
     * 被查看的证件号必须可查。记录<b>字段名与个数，不记值</b>：审计明细包含明文等同于在哈希链之外
     * 另存一份无掩码副本。未实际还原任何字段时不记录，避免每次打开详情页都产生一条无效记录。
     */
    private void auditUnmaskedRead(Long tenantId, UserEntity user, Map<String, Object> attrs) {
        List<String> revealed = attributeService.maskedKeysPresent(tenantId, attrs);
        if (revealed.isEmpty()) {
            return;
        }
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("revealedAttributes", revealed);
        detail.put("revealedCount", revealed.size());
        detail.put("reason", "console_detail_unmasked");
        audit(tenantId, "user.attributes_unmasked", user.getId(), user.getUsername(),
                AuditResult.SUCCESS, detail);
    }

    public PageResult<UserVO> page(Long tenantId, UserQuery query) {
        return page(tenantId, query, "user_list");
    }

    /**
     * @param revealScope 揭开脱敏字段时写进审计 {@code detail.scope} 的来源标签。单列一个参数是因为
     *                    {@link #exportCsv} 也走这里取数，把 CSV 导出记成控制台列表查询会失真。
     */
    PageResult<UserVO> page(Long tenantId, UserQuery query, String revealScope) {
        LambdaQueryWrapper<UserEntity> wrapper = new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getTenantId, tenantId)
                .eq(query.getStatus() != null && !query.getStatus().isBlank(),
                        UserEntity::getStatus, query.getStatus())
                .eq(query.getUserType() != null && !query.getUserType().isBlank(),
                        UserEntity::getUserType, query.getUserType());
        if (query.getOrgId() != null) {
            List<Long> orgIds = Boolean.FALSE.equals(query.getIncludeSubOrgs())
                    ? List.of(query.getOrgId())
                    : orgService.subtreeOrgIds(tenantId, query.getOrgId());
            applyOrgScope(wrapper, tenantId, orgIds);
        }
        String keyword = query.getKeyword();
        if (keyword != null) {
            wrapper.and(w -> w.like(UserEntity::getUsername, keyword).or()
                    .like(UserEntity::getEmail, keyword).or()
                    .like(UserEntity::getMobile, keyword).or()
                    .like(UserEntity::getNickname, keyword).or()
                    .like(UserEntity::getRealName, keyword).or()
                    .like(UserEntity::getEmployeeNo, keyword));
        }
        applySort(wrapper, query);
        Page<UserEntity> page = userMapper.selectPage(
                new Page<>(query.getPageNum(), query.getPageSize()), wrapper);
        boolean allowUnmasked = Boolean.TRUE.equals(query.getUnmasked())
                && (SecurityUtils.isPlatformAdmin() || SecurityUtils.isTenantAdmin());
        Map<Long, String> orgNames = orgNameMap(tenantId, page.getRecords());
        List<UserVO> records = page.getRecords().stream()
                .map(user -> toVO(user, allowUnmasked, orgNames))
                .toList();
        if (allowUnmasked) {
            auditUnmaskedPageRead(tenantId, page, query, revealScope);
        }
        return PageResult.of(records, page.getTotal(), page.getCurrent(), page.getSize());
    }

    /**
     * 列表页的批量揭开同样留痕，并必须记出<b>规模</b>：
     * {@code GET /api/v1/users?unmasked=true&pageSize=500} 一次可取走 500 人的证件号原文，
     * 只给单条详情（{@link #auditUnmaskedRead}）补审计会让批量路径完全没有痕迹。一次分页只写
     * <b>一条</b>，不按行扇出：{@code AuditService} 是每租户一把 {@code ReentrantLock} +
     * {@code SELECT MAX(seq_no)}，500 行 500 条会灌满哈希链并挤占登录审计，规模放 detail 里。
     * 与单条路径同一纪律：只记字段名与人数，不记值；无字段被揭开时不记。
     */
    private void auditUnmaskedPageRead(Long tenantId, Page<UserEntity> page, UserQuery query,
                                       String revealScope) {
        Set<String> revealed = new LinkedHashSet<>();
        int users = 0;
        for (UserEntity user : page.getRecords()) {
            List<String> keys = attributeService.maskedKeysPresent(tenantId, JsonUtils.toMap(user.getAttributes()));
            if (keys.isEmpty()) {
                continue;
            }
            users++;
            revealed.addAll(keys);
        }
        if (revealed.isEmpty()) {
            return;
        }
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("scope", revealScope);
        detail.put("revealedAttributes", List.copyOf(revealed));
        detail.put("revealedUserCount", users);
        detail.put("matchedTotal", page.getTotal());
        detail.put("pageNum", query.getPageNum());
        detail.put("pageSize", query.getPageSize());
        audit(tenantId, "user.attributes_unmasked_bulk", null, null, AuditResult.SUCCESS, detail);
    }

    /**
     * 组织筛选的依据是用户归属该组织，而不是主组织恰好为该组织：
     * {@code nxi_user.primary_org_id} 只记录一个主组织，兼职归属全部位于 {@code nxi_user_org}
     * （{@link #bindOrgs} 每次将主组织一并写入该表），只按主组织筛选会遗漏兼职用户。
     * 使用子查询而非先取 user_id 再拼接大 IN：分页与计数由数据库一次完成，数千人部门将 ID 列表移入
     * Java 会超出 SQL 长度与堆容量。子查询中的 ID 全部来自本租户 {@code nxi_org}（{@code Long}），不存在
     * 拼接注入；{@code tenant_id} 必须显式写进子查询，本工程没有租户拦截器，遗漏该条件即使用其它租户的
     * 关系表筛选用户。包可见以便同包测试固定该 WHERE 的结构。
     */
    LambdaQueryWrapper<UserEntity> applyOrgScope(LambdaQueryWrapper<UserEntity> wrapper, Long tenantId,
                                                 List<Long> orgIds) {
        if (orgIds == null || orgIds.isEmpty()) {
            // MyBatis-Plus 对空集合的 in() 生成 "IN ()"，MySQL 报语法错误；退化成不加条件会让
            // 选中一个组织却列出全租户的人，因此显式置空结果集
            return wrapper.apply("1 = 0");
        }
        String ids = orgIds.stream().map(String::valueOf).collect(Collectors.joining(","));
        return wrapper.and(w -> w.in(UserEntity::getPrimaryOrgId, orgIds)
                .or()
                .inSql(UserEntity::getId, "SELECT user_id FROM nxi_user_org WHERE tenant_id = " + tenantId
                        + " AND org_id IN (" + ids + ")"));
    }

    /** 用户绑定的全部组织 ID（含主组织）。 */
    public List<Long> orgIdsOf(Long tenantId, Long userId) {
        UserEntity user = requireUser(tenantId, userId);
        Set<Long> orgIds = new LinkedHashSet<>();
        userOrgMapper.selectList(new LambdaQueryWrapper<UserOrgEntity>()
                        .eq(UserOrgEntity::getTenantId, tenantId)
                        .eq(UserOrgEntity::getUserId, userId)
                        .orderByAsc(UserOrgEntity::getSortNo)
                        .select(UserOrgEntity::getOrgId))
                .forEach(relation -> {
                    if (relation.getOrgId() != null) {
                        orgIds.add(relation.getOrgId());
                    }
                });
        if (user.getPrimaryOrgId() != null) {
            orgIds.add(user.getPrimaryOrgId());
        }
        return new ArrayList<>(orgIds);
    }

    private void applySort(LambdaQueryWrapper<UserEntity> wrapper, UserQuery query) {
        String sortBy = query.getSortBy();
        boolean asc = query.isAsc();
        if (sortBy == null) {
            wrapper.orderByDesc(UserEntity::getId);
            return;
        }
        switch (sortBy) {
            case "username" -> wrapper.orderBy(true, asc, UserEntity::getUsername);
            case "created_at" -> wrapper.orderBy(true, asc, UserEntity::getCreatedAt);
            case "last_login_at" -> wrapper.orderBy(true, asc, UserEntity::getLastLoginAt);
            case "status" -> wrapper.orderBy(true, asc, UserEntity::getStatus);
            case "employee_no" -> wrapper.orderBy(true, asc, UserEntity::getEmployeeNo);
            default -> wrapper.orderByDesc(UserEntity::getId);
        }
    }

    // ============================== 创建 / 更新 ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long create(Long tenantId, UserCreateRequest request) {
        return createInternal(tenantId, request, null);
    }

    /**
     * 按指定来源域建号：归属行直接写进 {@code membershipOrigin} 那个域，而不是先以
     * {@link #ORIGIN_MANUAL} 落一遍再由调用方补一次对齐。上游身份提供方首次登录建号走这里：
     * 若先写人工域再以 {@code FEDERATION:{idpId}} 域对齐，那一行的人工来源会永久留着，
     * 下一轮同一个上游把人移出该部门时因域不匹配而删不掉。
     */
    @Transactional(rollbackFor = Exception.class)
    public Long createWithOrgOrigin(Long tenantId, UserCreateRequest request, String membershipOrigin) {
        return createInternal(tenantId, request, membershipOrigin);
    }

    /**
     * @param membershipOrigin 新建账号的部门归属归到哪个来源域；null 按 {@link #ORIGIN_MANUAL}。
     *                         入站同步与上游登录建号会传它，来源标错会让下一轮写入无法在本域内对齐。
     */
    private Long createInternal(Long tenantId, UserCreateRequest request, String membershipOrigin) {
        if (findByUsername(tenantId, request.getUsername()) != null) {
            throw new BizException(ErrorCode.USER_EXISTS, "用户名已存在: " + request.getUsername());
        }
        checkContactUnique(tenantId, request.getEmail(), request.getMobile(), null);
        tenantService.checkUserQuota(tenantId);
        if (request.getPrimaryOrgId() != null) {
            orgService.requireOrg(tenantId, request.getPrimaryOrgId());
        }
        String status = request.getStatus() == null
                ? UserStatusFlow.PENDING_ACTIVATION : request.getStatus().trim().toUpperCase();
        if (!UserStatusFlow.isValid(status)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非法的用户状态: " + status);
        }
        Map<String, Object> attributes = attributeService.validate(tenantId, request.getAttributes(), null);

        UserEntity entity = new UserEntity();
        // uuid 列 NOT NULL 且无默认值，这里是全仓唯一的 nxi_user INSERT 收口（管理员建号 / CSV 导入 /
        // 自助注册 / JIT / 入站同步 / SCIM / DataBootstrap 全部汇流到此），在此生成即覆盖所有路径。
        // 入站同步要承接上游已有 uuid 时，由 createFromSource 建号后补写覆盖。
        entity.setUuid(CodecUtils.uuid());
        entity.setTenantId(tenantId);
        entity.setUsername(request.getUsername().trim());
        entity.setEmail(emptyToNull(request.getEmail()));
        entity.setMobile(emptyToNull(request.getMobile()));
        entity.setMobileCountryCode(request.getMobileCountryCode() == null
                ? "+86" : request.getMobileCountryCode());
        entity.setNickname(request.getNickname());
        entity.setDisplayName(request.getDisplayName());
        entity.setRealName(request.getRealName());
        entity.setAvatar(request.getAvatar());
        entity.setGender(request.getGender());
        entity.setBirthDate(request.getBirthDate());
        entity.setLocale(request.getLocale());
        entity.setTimezone(request.getTimezone());
        entity.setEmployeeNo(request.getEmployeeNo());
        entity.setJobTitle(request.getJobTitle());
        entity.setHireDate(request.getHireDate());
        entity.setPrimaryOrgId(request.getPrimaryOrgId());
        entity.setStatus(status);
        entity.setUserType(request.getUserType() == null ? "EMPLOYEE" : request.getUserType().toUpperCase());
        entity.setMustChangePassword(Boolean.TRUE.equals(request.getMustChangePassword()) ? 1 : 0);
        entity.setAttributes(attributes.isEmpty() ? null : JsonUtils.toJson(attributes));
        entity.setRemark(request.getRemark());
        userMapper.insert(entity);

        if (membershipOrigin == null || membershipOrigin.isBlank()) {
            bindOrgs(tenantId, entity.getId(), mergeOrgIds(request.getOrgIds(), request.getPrimaryOrgId()),
                    request.getPrimaryOrgId());
        } else {
            alignOrgsOfOrigin(tenantId, entity.getId(),
                    mergeOrgIds(request.getOrgIds(), request.getPrimaryOrgId()),
                    request.getPrimaryOrgId(), membershipOrigin, true);
        }
        if (request.getRawPassword() != null && !request.getRawPassword().isBlank()) {
            passwordService.setInitialPassword(tenantId, entity.getId(), request.getRawPassword(),
                    request.getMustChangePassword() == null || request.getMustChangePassword(),
                    SecurityUtils.currentUsername());
        }
        audit(tenantId, "user.created", entity.getId(), entity.getUsername(), AuditResult.SUCCESS, null);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_CREATED, tenantId)
                .with("userId", entity.getId())
                .with("username", entity.getUsername())
                .with("status", status));
        return entity.getId();
    }

    /**
     * 控制台「编辑用户」。表单渲染出的每一列都是权威的，留空即「把这个值去掉」，因此传入
     * {@link #FORM_CLEARABLE_FIELDS}。CSV 导入不走这个重载：文件里<b>没有</b>的那一列必须原样保留，
     * 见 {@link #update(Long, Long, UserUpdateRequest, Set)}。
     */
    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long userId, UserUpdateRequest request) {
        update(tenantId, userId, request, FORM_CLEARABLE_FIELDS);
    }

    /**
     * @param clearable 本次调用<b>有权清空</b>的字段名，取值必须在 {@link #CLEARABLE_USER_FIELDS} 内。
     *                  列入且请求值为 null 的字段执行显式 {@code SET NULL}；未列入的字段保持不变。
     *                  CSV 导入只提交表头里出现的列，没出现的列不得当成要清空。
     */
    @Transactional(rollbackFor = Exception.class)
    public void update(Long tenantId, Long userId, UserUpdateRequest request, Set<String> clearable) {
        UserEntity user = requireUser(tenantId, userId);
        // 修改邮箱是另一条接管路径：修改后通过忘记密码即可取得该账号，绕开 adminResetPassword。
        SecurityUtils.requireCanOperatePlatformAdmin(user.getIsPlatformAdmin());
        checkContactUnique(tenantId, request.getEmail(), request.getMobile(), userId);

        UserEntity update = new UserEntity();
        update.setId(userId);
        String nextEmail = emptyToNull(request.getEmail());
        String nextMobile = emptyToNull(request.getMobile());
        update.setEmail(nextEmail);
        update.setMobile(nextMobile);
        update.setMobileCountryCode(request.getMobileCountryCode());
        update.setNickname(request.getNickname());
        update.setDisplayName(request.getDisplayName());
        update.setRealName(request.getRealName());
        update.setAvatar(request.getAvatar());
        update.setGender(request.getGender());
        update.setBirthDate(request.getBirthDate());
        update.setLocale(request.getLocale());
        update.setTimezone(request.getTimezone());
        update.setEmployeeNo(request.getEmployeeNo());
        update.setJobTitle(request.getJobTitle());
        update.setHireDate(request.getHireDate());
        update.setLeaveDate(request.getLeaveDate());
        update.setUserType(request.getUserType() == null ? null : request.getUserType().toUpperCase());
        update.setRemark(request.getRemark());
        if (request.getPrimaryOrgId() != null) {
            orgService.requireOrg(tenantId, request.getPrimaryOrgId());
            update.setPrimaryOrgId(request.getPrimaryOrgId());
        }
        if (request.getAttributes() != null) {
            // 合并 + 校验必须一步做：先合并再校验会把「已停用字段的旧值」当成非法键报出去，
            // 于是存过该字段的用户从此再也保存不了。具体口径见 mergeAndValidate 的 javadoc
            Map<String, Object> validated = attributeService.mergeAndValidate(
                    tenantId, JsonUtils.toMap(user.getAttributes()), request.getAttributes(), userId);
            update.setAttributes(JsonUtils.toJson(validated));
        }
        if (contactReplaced(user.getEmail(), nextEmail, clearable.contains("email"))) {
            update.setEmailVerified(0);
        }
        if (contactReplaced(user.getMobile(), nextMobile, clearable.contains("mobile"))) {
            update.setMobileVerified(0);
        }
        userMapper.updateById(update);
        // updateById 在 NOT_NULL 更新策略下把 null 字段整体忽略，「清空」必须另走一条显式 SET NULL
        clearUserColumns(tenantId, userId, clearable, clearableValuesOf(update), SecurityUtils.currentUsername());

        if (request.getOrgIds() != null) {
            Long primary = request.getPrimaryOrgId() != null
                    ? request.getPrimaryOrgId()
                    : (request.getOrgIds().isEmpty() ? null : request.getOrgIds().get(0));
            bindOrgs(tenantId, userId, request.getOrgIds(), primary);
        }
        audit(tenantId, "user.updated", userId, user.getUsername(), AuditResult.SUCCESS, null);
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_UPDATED, tenantId)
                .with("userId", userId).with("username", user.getUsername()));
    }

    /** 归属来源分域的人工维护取值。词表定义在 {@link UserWritePort}，因为写入方有三家。 */
    private static final String ORIGIN_MANUAL = UserWritePort.ORIGIN_MANUAL;

    /**
     * 全量覆盖用户的多组织关系并同步主组织，写入的行归到 {@link #ORIGIN_MANUAL} 域。
     * <b>不按来源分域删除</b>：控制台提交的是管理员认定的完整部门清单，同步与上游登录建立的归属
     * 一并移除；代价是下一轮同步会重新写入 {@code SYNC:*} 的行。
     *
     * @return 归属是否发生变化（部门清单、顺序或主组织）。调用方据此决定是否发出事件：
     *         建号、改号与同步 upsert 都在各自收尾处发出事件，此处再发会使一次改动推送两次
     */
    @Transactional(rollbackFor = Exception.class)
    public boolean bindOrgs(Long tenantId, Long userId, Collection<Long> orgIds, Long primaryOrgId) {
        // 只取两列而不调 requireUser：bindOrgs 不校验用户是否存在，查不到就没有要保护的对象，
        // 传 null 给守卫正是这个语义
        UserEntity guard = orgBindingStateOf(tenantId, userId);
        SecurityUtils.requireCanOperatePlatformAdmin(guard == null ? null : guard.getIsPlatformAdmin());
        List<Long> ids = normalizedOrgIds(orgIds);
        ids.forEach(orgId -> orgService.requireOrg(tenantId, orgId));
        Long primary = pickedPrimary(ids, primaryOrgId);

        List<Long> held = userOrgMapper.selectList(new LambdaQueryWrapper<UserOrgEntity>()
                        .eq(UserOrgEntity::getTenantId, tenantId)
                        .eq(UserOrgEntity::getUserId, userId)
                        .orderByAsc(UserOrgEntity::getSortNo)
                        .select(UserOrgEntity::getOrgId))
                .stream().map(UserOrgEntity::getOrgId).toList();
        Long heldPrimary = guard == null ? null : guard.getPrimaryOrgId();

        userOrgMapper.delete(new LambdaQueryWrapper<UserOrgEntity>()
                .eq(UserOrgEntity::getTenantId, tenantId)
                .eq(UserOrgEntity::getUserId, userId));
        insertOrgRows(tenantId, userId, ids, primary, ORIGIN_MANUAL);
        applyPrimaryOrg(tenantId, userId, primary);
        // 组织也是授权主体（组织上有角色绑定），换部门等于换了一组有效角色
        authzCacheInvalidator.evictDirectorySubject(tenantId, userId);
        // 顺序也算变化：sortNo 决定 orgIds.get(0)，而那是下游取主组织的依据
        return !held.equals(ids) || !Objects.equals(heldPrimary, primary);
    }

    /**
     * 控制台 / OpenAPI 的「覆盖用户所属组织」入口：校验用户存在 → 改归属 → 审计 → 变更事件。
     *
     * <p>审计与事件不能放进 {@link #bindOrgs}：它还被建号、改号与同步 upsert 复用，三处都已在自己的
     * 收尾处发过 {@code USER_CREATED} / {@code USER_UPDATED}；在里面再发一次会推两遍，建号时还会先
     * 冒出一条指向尚不存在用户的 {@code user.updated}。这里要求用户存在而 {@link #bindOrgs} 不要求：
     * 与同一资源的 {@code GET}（{@link #orgIdsOf}）统一到「不存在即报错」，避免往
     * {@code nxi_user_org} 插入指向不存在用户的孤儿行。</p>
     */
    @Transactional(rollbackFor = Exception.class)
    public void replaceOrgs(Long tenantId, Long userId, Collection<Long> orgIds, Long primaryOrgId) {
        UserEntity user = requireUser(tenantId, userId);
        boolean changed = bindOrgs(tenantId, userId, orgIds, primaryOrgId);
        audit(tenantId, "user.updated", userId, user.getUsername(), AuditResult.SUCCESS, null);
        if (changed) {
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_UPDATED, tenantId)
                    .with("userId", userId).with("username", user.getUsername()));
        }
    }

    /**
     * 只在 {@code origin} 这一个来源域内做增量对齐：删除该域内不再需要的行，将本次解析出
     * 而任何域都不存在的行以本域写入，<b>其余来源的行不作任何修改</b>。
     *
     * <p>这是同步 / 上游登录这类自动写入方的口径。缺少来源分域时两条链路会互相覆盖：同步将用户移出
     * 部门后，下一次登录又自动写回；反之一次登录也可能删除同步刚建立的权威归属。不采用先删本域旧行
     * 再整批写回：{@code uk_user_org(user_id, org_id)} 全局唯一，一个组织只能有一行，若 orgA 的行由
     * 管理员创建（{@code MANUAL}）而本轮同步也解析出 orgA，先删后写会触发唯一键冲突。因此写入是增量的：
     * 已存在的行保留自身来源，只补充缺失行。</p>
     *
     * @param origin       来源域，取值见 {@link UserWritePort#originOfSource} / {@link UserWritePort#originOfFederation}；
     *                     空按 {@link #ORIGIN_MANUAL} 处理
     * @param claimPrimary 是否由本次写入主张主组织。同步在 SOURCE_WINS 下为 true；上游登录只在
     *                     {@code PRIMARY_ONLY} 为 true，{@code FOLLOW} 不覆盖管理员手工指定的主组织
     * @return 归属是否发生变化（有行增删）。上游登录每次都经过此处，无条件发出 {@code user.updated}
     *         会使每次登录都向所有下游推送一次全量
     */
    @Transactional(rollbackFor = Exception.class)
    public boolean alignOrgsOfOrigin(Long tenantId, Long userId, Collection<Long> orgIds, Long primaryOrgId,
                                     String origin, boolean claimPrimary) {
        String domain = origin == null || origin.isBlank() ? ORIGIN_MANUAL : origin.trim();
        List<Long> ids = normalizedOrgIds(orgIds);
        ids.forEach(orgId -> orgService.requireOrg(tenantId, orgId));
        Long primary = pickedPrimary(ids, primaryOrgId);

        List<UserOrgEntity> existing = userOrgMapper.selectList(new LambdaQueryWrapper<UserOrgEntity>()
                .eq(UserOrgEntity::getTenantId, tenantId)
                .eq(UserOrgEntity::getUserId, userId));
        Set<Long> held = new LinkedHashSet<>();
        boolean changed = false;
        int nextSortNo = 0;
        for (UserOrgEntity row : existing) {
            held.add(row.getOrgId());
            if (row.getSortNo() != null && row.getSortNo() >= nextSortNo) {
                nextSortNo = row.getSortNo() + 1;
            }
            // 只回收自己域内的行：别的域说这个人在这个部门，那就当它存在
            if (domain.equals(row.getOrigin()) && !ids.contains(row.getOrgId())) {
                userOrgMapper.deleteById(row.getId());
                held.remove(row.getOrgId());
                changed = true;
            }
        }
        for (Long orgId : ids) {
            if (held.contains(orgId)) {
                continue;
            }
            UserOrgEntity relation = new UserOrgEntity();
            relation.setTenantId(tenantId);
            relation.setUserId(userId);
            relation.setOrgId(orgId);
            relation.setOrigin(domain);
            relation.setPrimaryFlag(0);
            relation.setSortNo(nextSortNo++);
            userOrgMapper.insert(relation);
            changed = true;
        }
        if (claimPrimary && primary != null) {
            applyPrimaryOrg(tenantId, userId, primary);
            authzCacheInvalidator.evictDirectorySubject(tenantId, userId);
            return changed;
        }
        // 不主张主组织时仍须保持不变式：primary_org_id 指向的组织必须在绑定表中有行。本次删除的行
        // 可能恰好是主组织，不处理会使 SCIM 与目录接口返回该用户并不属于的主组织
        repointPrimaryIfStale(tenantId, userId);
        authzCacheInvalidator.evictDirectorySubject(tenantId, userId);
        return changed;
    }

    /** 一次取回归属改写所需的两列：平台管理员标志（守卫）与当前主组织（判断是否发生变化）。行不存在时返回 null。 */
    private UserEntity orgBindingStateOf(Long tenantId, Long userId) {
        return userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getId, userId)
                .eq(UserEntity::getTenantId, tenantId)
                .select(UserEntity::getIsPlatformAdmin, UserEntity::getPrimaryOrgId)
                .last("LIMIT 1"));
    }

    /** 去空去重，保持传入顺序 —— 顺序决定了谁是第一个、因而决定默认主组织。 */
    private static List<Long> normalizedOrgIds(Collection<Long> orgIds) {
        return orgIds == null ? List.of()
                : orgIds.stream().filter(java.util.Objects::nonNull).distinct().toList();
    }

    /** 主组织取值：显式指定且确实在集合里才认，否则拿集合里的第一个。 */
    private static Long pickedPrimary(List<Long> ids, Long primaryOrgId) {
        if (primaryOrgId != null && ids.contains(primaryOrgId)) {
            return primaryOrgId;
        }
        return ids.isEmpty() ? null : ids.get(0);
    }

    private void insertOrgRows(Long tenantId, Long userId, List<Long> ids, Long primary, String origin) {
        int sortNo = 0;
        for (Long orgId : ids) {
            UserOrgEntity relation = new UserOrgEntity();
            relation.setTenantId(tenantId);
            relation.setUserId(userId);
            relation.setOrgId(orgId);
            relation.setOrigin(origin);
            relation.setPrimaryFlag(orgId.equals(primary) ? 1 : 0);
            relation.setSortNo(sortNo++);
            userOrgMapper.insert(relation);
        }
    }

    /**
     * 将主组织指针与绑定表的主标记对齐：同一用户至多一行 {@code primary_flag=1}，且必须是
     * {@code nxi_user.primary_org_id} 指向的组织。主标记不在插入时固定，调用方因此无需关心行的
     * 来源：上游登录可将主组织指向 {@code SYNC:*} 来源的既有行，主标记由本指针维护。
     */
    private void applyPrimaryOrg(Long tenantId, Long userId, Long primary) {
        UserEntity update = new UserEntity();
        update.setId(userId);
        update.setPrimaryOrgId(primary);
        userMapper.updateById(update);
        userOrgMapper.update(null, new LambdaUpdateWrapper<UserOrgEntity>()
                .eq(UserOrgEntity::getTenantId, tenantId)
                .eq(UserOrgEntity::getUserId, userId)
                .set(UserOrgEntity::getPrimaryFlag, 0));
        if (primary == null) {
            // updateById 在 NOT_NULL 策略下会整体跳过 null，清空必须另走一条显式 SET NULL
            userMapper.clearPrimaryOrg(userId);
            return;
        }
        userOrgMapper.update(null, new LambdaUpdateWrapper<UserOrgEntity>()
                .eq(UserOrgEntity::getTenantId, tenantId)
                .eq(UserOrgEntity::getUserId, userId)
                .eq(UserOrgEntity::getOrgId, primary)
                .set(UserOrgEntity::getPrimaryFlag, 1));
    }

    /**
     * 主组织指针指向已不属于该用户的组织时，改指到剩余归属的第一条。以一条 {@code selectCount}
     * 换取一次可能的修复：只在单用户写入（登录、单条同步）路径执行，批量同步的归属覆盖由
     * {@code claimPrimary=true} 直接给定主组织，不经过此处。
     */
    private void repointPrimaryIfStale(Long tenantId, Long userId) {
        UserEntity user = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getId, userId)
                .eq(UserEntity::getTenantId, tenantId)
                .select(UserEntity::getPrimaryOrgId)
                .last("LIMIT 1"));
        Long current = user == null ? null : user.getPrimaryOrgId();
        if (current == null) {
            return;
        }
        boolean stillMember = userOrgMapper.selectCount(new LambdaQueryWrapper<UserOrgEntity>()
                .eq(UserOrgEntity::getTenantId, tenantId)
                .eq(UserOrgEntity::getUserId, userId)
                .eq(UserOrgEntity::getOrgId, current)) > 0;
        if (stillMember) {
            applyPrimaryOrg(tenantId, userId, current);
            return;
        }
        UserOrgEntity fallback = userOrgMapper.selectOne(new LambdaQueryWrapper<UserOrgEntity>()
                .eq(UserOrgEntity::getTenantId, tenantId)
                .eq(UserOrgEntity::getUserId, userId)
                .orderByAsc(UserOrgEntity::getSortNo)
                .orderByAsc(UserOrgEntity::getId)
                .last("LIMIT 1"));
        applyPrimaryOrg(tenantId, userId, fallback == null ? null : fallback.getOrgId());
    }

    /** 增量绑定单个组织。primary=true 时同步主组织并清除其它关系的主标记。 */
    @Transactional(rollbackFor = Exception.class)
    public void bindOrg(Long tenantId, Long userId, Long orgId, boolean primary) {
        orgService.requireOrg(tenantId, orgId);
        requireUser(tenantId, userId);
        UserOrgEntity existing = userOrgMapper.selectOne(new LambdaQueryWrapper<UserOrgEntity>()
                .eq(UserOrgEntity::getTenantId, tenantId)
                .eq(UserOrgEntity::getUserId, userId)
                .eq(UserOrgEntity::getOrgId, orgId)
                .last("LIMIT 1"));
        if (existing == null) {
            UserOrgEntity relation = new UserOrgEntity();
            relation.setTenantId(tenantId);
            relation.setUserId(userId);
            relation.setOrgId(orgId);
            // 增量绑定来自控制台，归人工域：这样它就不会被下一轮同步的域内对齐回收掉
            relation.setOrigin(ORIGIN_MANUAL);
            relation.setPrimaryFlag(primary ? 1 : 0);
            relation.setSortNo(0);
            userOrgMapper.insert(relation);
        } else if (primary && !Integer.valueOf(1).equals(existing.getPrimaryFlag())) {
            UserOrgEntity update = new UserOrgEntity();
            update.setId(existing.getId());
            update.setPrimaryFlag(1);
            userOrgMapper.updateById(update);
        }
        if (primary) {
            userOrgMapper.update(null, new LambdaUpdateWrapper<UserOrgEntity>()
                    .eq(UserOrgEntity::getTenantId, tenantId)
                    .eq(UserOrgEntity::getUserId, userId)
                    .ne(UserOrgEntity::getOrgId, orgId)
                    .set(UserOrgEntity::getPrimaryFlag, 0));
            UserEntity update = new UserEntity();
            update.setId(userId);
            update.setPrimaryOrgId(orgId);
            userMapper.updateById(update);
        }
        // 新增一条组织归属同样换掉了有效角色（组织上的绑定会继承下来）
        authzCacheInvalidator.evictDirectorySubject(tenantId, userId);
    }

    /**
     * 把 {@code orgId} 设为主组织，前提是这个人确实属于它；不属于时返回 false 且一行都不写。
     * 供上游登录的 {@code PRIMARY_ONLY} 使用：该档只授权改主指针，不授权新增归属。「属于」是唯一
     * 前提，{@code uk} 约束保证不了（那一行可以根本不存在），指到他不在的部门会让目录与 SCIM
     * 报出自相矛盾的账号。
     */
    @Transactional(rollbackFor = Exception.class)
    public boolean setPrimaryOrgIfMember(Long tenantId, Long userId, Long orgId) {
        if (orgId == null) {
            return false;
        }
        boolean member = userOrgMapper.selectCount(new LambdaQueryWrapper<UserOrgEntity>()
                .eq(UserOrgEntity::getTenantId, tenantId)
                .eq(UserOrgEntity::getUserId, userId)
                .eq(UserOrgEntity::getOrgId, orgId)) > 0;
        if (!member) {
            return false;
        }
        applyPrimaryOrg(tenantId, userId, orgId);
        return true;
    }

    // ============================== 生命周期 ==============================

    @Transactional(rollbackFor = Exception.class)
    public void changeStatus(Long tenantId, Long userId, String targetStatus, String reason, String operator) {
        UserEntity user = requireUser(tenantId, userId);
        // 停用是拒绝服务而非提权，但同样意味着租户管理员可使平台管理员失效，
        // 且唯一管理员被停用后无法进入控制台恢复。
        SecurityUtils.requireCanOperatePlatformAdmin(user.getIsPlatformAdmin());
        String target = targetStatus == null ? "" : targetStatus.trim().toUpperCase();
        if (!UserStatusFlow.isValid(target)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "非法的用户状态: " + targetStatus);
        }
        String current = user.getStatus();
        if (!UserStatusFlow.canTransit(current, target)) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "用户状态不允许从 " + current + " 变更为 " + target);
        }
        /*
         * LOCKED → LOCKED 不能直接返回：连续失败触发的是时限锁（status=LOCKED + locked_until），
         * isLocked 只要读到 locked_until 就以其为准。管理员将自动锁定的账号再次置为 LOCKED 意在改为
         * 手工锁，提前 return 会使该操作成为空操作，locked_until 到点后账号自动解锁。因此带
         * locked_until 的同态迁移必须继续执行，由 clearLoginLock 清除 locked_until。
         */
        if (current.equals(target)
                && !(UserStatusFlow.LOCKED.equals(target) && user.getLockedUntil() != null)) {
            return;
        }
        UserEntity update = new UserEntity();
        update.setId(userId);
        update.setStatus(target);
        if (UserStatusFlow.OFFBOARDED.equals(target)) {
            update.setLeaveDate(LocalDate.now());
        }
        userMapper.updateById(update);
        if (UserStatusFlow.ACTIVE.equals(target) || UserStatusFlow.SUSPENDED.equals(target)
                || UserStatusFlow.LOCKED.equals(target)) {
            userMapper.clearLoginLock(userId);
        }

        String eventType = switch (target) {
            case UserStatusFlow.ACTIVE -> UserStatusFlow.LOCKED.equals(current)
                    ? IdentityEvents.USER_UNLOCKED : IdentityEvents.USER_ACTIVATED;
            case UserStatusFlow.SUSPENDED -> IdentityEvents.USER_SUSPENDED;
            case UserStatusFlow.OFFBOARDED -> IdentityEvents.USER_OFFBOARDED;
            case UserStatusFlow.LOCKED -> IdentityEvents.USER_LOCKED;
            default -> IdentityEvents.USER_UPDATED;
        };
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("from", current);
        detail.put("to", target);
        detail.put("reason", reason);
        detail.put("operator", operator);
        AuditResult result = AuditResult.SUCCESS;
        audit(tenantId, eventType, userId, user.getUsername(), result, detail);
        eventPublisher.publish(IdentityEvent.of(eventType, tenantId)
                .with("userId", userId)
                .with("username", user.getUsername())
                .with("from", current)
                .with("to", target)
                .with("reason", reason));
    }

    @Transactional(rollbackFor = Exception.class)
    public void unlock(Long tenantId, Long userId) {
        UserEntity user = requireUser(tenantId, userId);
        // 与 changeStatus 同一口径：锁定 / 解锁平台管理员也归平台管理员管，
        // 否则租户侧可以把一个刚被人工锁定的管理员放回来继续尝试。
        SecurityUtils.requireCanOperatePlatformAdmin(user.getIsPlatformAdmin());
        if (!UserStatusFlow.LOCKED.equals(user.getStatus()) && user.getLockedUntil() == null) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "用户当前未处于锁定状态");
        }
        UserEntity update = new UserEntity();
        update.setId(userId);
        if (UserStatusFlow.LOCKED.equals(user.getStatus())) {
            update.setStatus(UserStatusFlow.ACTIVE);
        }
        userMapper.updateById(update);
        userMapper.clearLoginLock(userId);
        audit(tenantId, IdentityEvents.USER_UNLOCKED, userId, user.getUsername(), AuditResult.SUCCESS,
                Map.of("manual", true));
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_UNLOCKED, tenantId)
                .with("userId", userId).with("username", user.getUsername()));
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long tenantId, Long userId, boolean force, String reason) {
        UserEntity user = requireUser(tenantId, userId);
        // 删除后重启会由 DataBootstrap 重建一个全新管理员，易被误认为原账号已恢复；
        // 但重建之前平台无人可进入控制台，且旧账号的审计归属中断。
        SecurityUtils.requireCanOperatePlatformAdmin(user.getIsPlatformAdmin());
        if (!force && !UserStatusFlow.OFFBOARDED.equals(user.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED,
                    "请先将用户置为 OFFBOARDED（离职）再删除，或使用强制删除");
        }
        userMapper.deleteById(userId);
        userOrgMapper.delete(new LambdaQueryWrapper<UserOrgEntity>()
                .eq(UserOrgEntity::getTenantId, tenantId)
                .eq(UserOrgEntity::getUserId, userId));
        groupMemberMapper.delete(new LambdaQueryWrapper<GroupMemberEntity>()
                .eq(GroupMemberEntity::getTenantId, tenantId)
                .eq(GroupMemberEntity::getUserId, userId));
        // 角色绑定一并回收：用户删除后这些绑定仍占用角色的成员数上限，
        // 使后续成员无法加入并返回「角色成员数已达上限」
        subjectRoleService.revokeAll(tenantId, SubjectTypes.USER, userId,
                "用户已删除: " + (reason == null ? "" : reason), "system:identity");
        audit(tenantId, "user.deleted", userId, user.getUsername(), AuditResult.SUCCESS,
                Map.of("force", force, "reason", reason == null ? "" : reason));
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_DELETED, tenantId)
                // uuid 是下游开通按外部标识定位账号的唯一依据：用户行已经逻辑删除，
                // 消费方（AppProvisioningService）读不到它，只能从事件里拿
                .with("userId", userId).with("username", user.getUsername())
                .with("uuid", user.getUuid()).with("reason", reason));
    }

    // ============================== 登录失败计数与锁定 ==============================

    /** 登录失败计数，达到策略阈值后锁定账号。认证模块在口令校验失败后调用。 */
    @Transactional(rollbackFor = Exception.class)
    public void recordLoginFailure(Long tenantId, Long userId) {
        UserEntity user = userId == null ? null : userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getId, userId)
                .eq(UserEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (user == null) {
            return;
        }
        int count = (user.getFailedLoginCount() == null ? 0 : user.getFailedLoginCount()) + 1;
        userMapper.incrFailedLoginCount(userId);
        /*
         * 阈值判定必须用自增之后的值，不能用自增前快照上的 +1：并发的 N 次失败会同时读到同一个
         * 旧值、各自算出 count=1，谁也不触发锁定。计数器只增不减，自增后重读到的值不会小于本次
         * 自增的结果。
         */
        Integer latest = userMapper.selectFailedLoginCount(userId);
        if (latest != null) {
            count = latest;
        }

        PasswordPolicyEntity policy = policyService.getEffectivePolicy(tenantId);
        int max = policy.getMaxFailedAttempts() == null ? 5 : policy.getMaxFailedAttempts();
        boolean shouldLock = max > 0 && count >= max && !UserStatusFlow.OFFBOARDED.equals(user.getStatus());
        if (shouldLock) {
            int lockMinutes = policy.getLockDurationMinutes() == null ? 30 : policy.getLockDurationMinutes();
            LocalDateTime lockedUntil = LocalDateTime.now().plusMinutes(Math.max(1, lockMinutes));
            UserEntity update = new UserEntity();
            update.setId(userId);
            update.setLockedUntil(lockedUntil);
            if (UserStatusFlow.ACTIVE.equals(user.getStatus())
                    || UserStatusFlow.PENDING_ACTIVATION.equals(user.getStatus())) {
                update.setStatus(UserStatusFlow.LOCKED);
            }
            userMapper.updateById(update);
            audit(tenantId, IdentityEvents.USER_LOCKED, userId, user.getUsername(), AuditResult.SUCCESS,
                    Map.of("failedLoginCount", count, "lockedUntil", lockedUntil.toString()));
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_LOCKED, tenantId)
                    .with("userId", userId)
                    .with("username", user.getUsername())
                    .with("failedLoginCount", count)
                    .with("lockedUntil", lockedUntil.toString()));
        }
    }

    /** 登录成功后重置失败计数、解除到期锁定并记录登录痕迹。 */
    @Transactional(rollbackFor = Exception.class)
    public void recordLoginSuccess(Long tenantId, Long userId, String ip) {
        UserEntity user = userId == null ? null : userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                .eq(UserEntity::getId, userId)
                .eq(UserEntity::getTenantId, tenantId)
                .last("LIMIT 1"));
        if (user == null) {
            return;
        }
        userMapper.markLoginSuccess(userId, LocalDateTime.now(), ip == null ? "" : ip);
        if (UserStatusFlow.LOCKED.equals(user.getStatus())
                && (user.getLockedUntil() == null || user.getLockedUntil().isBefore(LocalDateTime.now()))) {
            UserEntity update = new UserEntity();
            update.setId(userId);
            update.setStatus(UserStatusFlow.ACTIVE);
            userMapper.updateById(update);
            eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_UNLOCKED, tenantId)
                    .with("userId", userId).with("auto", true));
        }
    }

    /**
     * 账号是否仍在锁定期内。<b>两种锁的语义不同。</b>连续失败触发的是<b>时限锁</b>，
     * 必定同时写 {@code locked_until}
     * （{@link #recordLoginFailure}），到点自动放行、不需要任何作业；{@link #recordLoginSuccess}
     * 里的自动解锁也只有放行之后才跑得到。管理员手工置的 {@code LOCKED} 不带 {@code locked_until}，
     * 是「等人来解」，一直有效。{@code PasswordService#releaseBruteForceLock} 的
     * 「只认 locked_until」是同一个前提。</p>
     */
    public boolean isLocked(UserEntity user) {
        if (user == null) {
            return false;
        }
        if (user.getLockedUntil() != null) {
            return user.getLockedUntil().isAfter(LocalDateTime.now());
        }
        return UserStatusFlow.LOCKED.equals(user.getStatus());
    }

    // ============================== 身份源同步（UserWritePort 复用） ==============================

    @Transactional(rollbackFor = Exception.class)
    public Long upsertFromSource(UserWritePort.UserUpsertRequest request) {
        Long tenantId = request.getTenantId();
        String strategy = request.getConflictStrategy() == null
                ? "SOURCE_WINS" : request.getConflictStrategy().toUpperCase();
        UserEntity existing = resolveExistingUser(request);

        if (existing == null) {
            return createFromSource(tenantId, request);
        }
        if ("IAM_WINS".equals(strategy)) {
            return existing.getId();
        }
        Set<String> mergeFields = "FIELD_MERGE".equals(strategy)
                ? new LinkedHashSet<>(request.getMergeFields() == null ? List.of() : request.getMergeFields())
                : null;
        return updateFromSource(tenantId, existing, request, strategy, mergeFields);
    }

    private UserEntity resolveExistingUser(UserWritePort.UserUpsertRequest request) {
        Long tenantId = request.getTenantId();
        if (request.getExistingUserId() != null) {
            UserEntity user = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                    .eq(UserEntity::getId, request.getExistingUserId())
                    .eq(UserEntity::getTenantId, tenantId)
                    .last("LIMIT 1"));
            if (user != null) {
                return user;
            }
        }
        if (request.getIdSourceId() != null && request.getExternalId() != null) {
            UserEntity user = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                    .eq(UserEntity::getTenantId, tenantId)
                    .eq(UserEntity::getIdSourceId, request.getIdSourceId())
                    .eq(UserEntity::getExternalId, request.getExternalId())
                    .last("LIMIT 1"));
            if (user != null) {
                return user;
            }
        }
        if (request.getUsername() != null && !request.getUsername().isBlank()) {
            UserEntity user = findByUsername(tenantId, request.getUsername().trim());
            if (user != null) {
                return user;
            }
        }
        if (request.getEmail() != null && !request.getEmail().isBlank()) {
            UserEntity user = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                    .eq(UserEntity::getTenantId, tenantId)
                    .eq(UserEntity::getEmail, request.getEmail().trim())
                    .last("LIMIT 1"));
            if (user != null) {
                return user;
            }
        }
        if (request.getMobile() != null && !request.getMobile().isBlank()) {
            UserEntity user = userMapper.selectOne(new LambdaQueryWrapper<UserEntity>()
                    .eq(UserEntity::getTenantId, tenantId)
                    .eq(UserEntity::getMobile, request.getMobile().trim())
                    .last("LIMIT 1"));
            if (user != null) {
                return user;
            }
        }
        return null;
    }

    private Long createFromSource(Long tenantId, UserWritePort.UserUpsertRequest request) {
        // 校验排在建号之前：置于 create() 之后会留下已落库的部分完成用户，
        // 而同步明细只显示一条失败，两者不一致
        String syncedUuid = emptyToNull(request.getUuid());
        if (syncedUuid != null && syncedUuid.length() > UUID_MAX_LENGTH) {
            // 刻意不截断：截断得到的 32 位值形式合法但与上游不一致，而 uuid 只在创建时写入一次，
            // 之后没有纠正机会。使该用户记录明确失败，同步明细给出的原因可直接据以处理。
            throw new BizException(ErrorCode.BAD_REQUEST, "同步提供的 uuid 长度为 " + syncedUuid.length()
                    + "，超过 nxi_user.uuid 的列宽 " + UUID_MAX_LENGTH
                    + "；请在源侧改用不超过 " + UUID_MAX_LENGTH + " 位的标识，"
                    + "或把 uuid 映射规则去掉、由本系统自行生成");
        }
        tenantService.checkUserQuota(tenantId);
        UserCreateRequest create = new UserCreateRequest();
        create.setUsername(request.getUsername());
        create.setEmail(request.getEmail());
        create.setMobile(request.getMobile());
        create.setNickname(request.getNickname());
        create.setDisplayName(request.getDisplayName());
        create.setRealName(request.getRealName());
        create.setAvatar(request.getAvatar());
        create.setEmployeeNo(request.getEmployeeNo());
        create.setJobTitle(request.getJobTitle());
        create.setHireDate(request.getHireDate());
        create.setPrimaryOrgId(request.getPrimaryOrgId());
        create.setOrgIds(request.getOrgIds());
        create.setStatus(request.getStatus());
        create.setUserType(request.getUserType());
        create.setLocale(request.getLocale());
        Long userId = createInternal(tenantId, create, request.getMembershipOrigin());

        UserEntity update = new UserEntity();
        update.setId(userId);
        update.setIdSourceId(request.getIdSourceId());
        update.setExternalId(request.getExternalId());
        // 承接上游已有的 uuid；为 null 时 NOT_NULL 更新策略会整体忽略这次赋值，
        // 保留 create() 自己生成的那个。已存在的用户走 updateFromSource，那边刻意没有这个分支。
        update.setUuid(syncedUuid);
        if (request.getRawPassword() == null || request.getRawPassword().isBlank()) {
            // 外部身份源不提供可同步的口令（DATABASE / LDAP / SCIM 上游均不提供），账号没有
            // nxi_credential 行，口令登录只返回 BAD_CREDENTIALS。写入首登必须改密标记，使通过魔法链接 /
            // Passkey 等无口令方式登录的用户先设置口令。自助注册与上游 JIT 建号不经过此处，不会误设。
            update.setMustChangePassword(1);
        }
        if (request.getAttributes() != null && !request.getAttributes().isEmpty()) {
            Map<String, Object> validated = attributeService.validate(tenantId, request.getAttributes(), userId);
            update.setAttributes(JsonUtils.toJson(validated));
        }
        try {
            userMapper.updateById(update);
        } catch (DuplicateKeyException e) {
            // 只有 uk_user_uuid 会在此处冲突（用户名未被修改，扩展属性无唯一约束）。必须用 catch 而不是
            // 预查：uk_user_uuid 是普通唯一索引，软删的墓碑行仍占用该键，而 @TableLogic 会给任何经 mapper
            // 的预查自动附加 deleted=0，预查读不到墓碑行。此处将驱动异常转换为可操作的失败明细。
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "同步提供的 uuid 已被占用（含已软删除的历史账号）: " + update.getUuid()
                            + "；请确认上游标识没有重复，或把 uuid 映射规则去掉、由本系统自行生成");
        }
        if (request.getRawPassword() != null && !request.getRawPassword().isBlank()) {
            passwordService.setInitialPassword(tenantId, userId, request.getRawPassword(), true,
                    request.getOperator());
        }
        return userId;
    }

    private Long updateFromSource(Long tenantId, UserEntity existing, UserWritePort.UserUpsertRequest request,
                                  String strategy, Set<String> mergeFields) {
        boolean sourceWins = "SOURCE_WINS".equals(strategy);
        UserEntity update = new UserEntity();
        update.setId(existing.getId());
        boolean touched = false;

        if (request.getEmail() != null && (sourceWins || allowed(mergeFields, "email"))) {
            update.setEmail(request.getEmail());
            touched = true;
        }
        if (request.getMobile() != null && (sourceWins || allowed(mergeFields, "mobile"))) {
            update.setMobile(request.getMobile());
            touched = true;
        }
        if (request.getNickname() != null && (sourceWins || allowed(mergeFields, "nickname"))) {
            update.setNickname(request.getNickname());
            touched = true;
        }
        if (request.getDisplayName() != null && (sourceWins || allowed(mergeFields, "displayName"))) {
            update.setDisplayName(request.getDisplayName());
            touched = true;
        }
        if (request.getRealName() != null && (sourceWins || allowed(mergeFields, "realName"))) {
            update.setRealName(request.getRealName());
            touched = true;
        }
        if (request.getAvatar() != null && (sourceWins || allowed(mergeFields, "avatar"))) {
            update.setAvatar(request.getAvatar());
            touched = true;
        }
        if (request.getEmployeeNo() != null && (sourceWins || allowed(mergeFields, "employeeNo"))) {
            update.setEmployeeNo(request.getEmployeeNo());
            touched = true;
        }
        if (request.getJobTitle() != null && (sourceWins || allowed(mergeFields, "jobTitle"))) {
            update.setJobTitle(request.getJobTitle());
            touched = true;
        }
        if (request.getHireDate() != null && (sourceWins || allowed(mergeFields, "hireDate"))) {
            update.setHireDate(request.getHireDate());
            touched = true;
        }
        if (request.getLocale() != null && (sourceWins || allowed(mergeFields, "locale"))) {
            update.setLocale(request.getLocale());
            touched = true;
        }
        if (request.getUserType() != null && (sourceWins || allowed(mergeFields, "userType"))) {
            update.setUserType(request.getUserType());
            touched = true;
        }
        if (request.getIdSourceId() != null) {
            update.setIdSourceId(request.getIdSourceId());
            touched = true;
        }
        if (request.getExternalId() != null) {
            update.setExternalId(request.getExternalId());
            touched = true;
        }
        if (request.getAttributes() != null && (sourceWins || allowed(mergeFields, "attributes"))) {
            // SOURCE_WINS 整包替换启用字段，但已停用字段的旧值不属于可替换范围：
            // 即使上游本次未提供任何值，也不得清除库中该值
            Map<String, Object> validated = sourceWins
                    ? attributeService.replaceAndValidate(tenantId, JsonUtils.toMap(existing.getAttributes()),
                            request.getAttributes(), existing.getId())
                    : attributeService.mergeAndValidate(tenantId, JsonUtils.toMap(existing.getAttributes()),
                            request.getAttributes(), existing.getId());
            update.setAttributes(JsonUtils.toJson(validated));
            touched = true;
        }
        if (touched) {
            userMapper.updateById(update);
        }
        // 刻意放在 touched 之外：源里全空的那一轮一个字段都不会赋值，touched 恒为 false，
        // 而那正是最需要清空本地列的一轮——留在库里的旧手机号会继续收到找回口令与登录验证码
        clearUserColumns(tenantId, existing.getId(),
                clearableFromSource(request, sourceWins, mergeFields),
                clearableValuesOf(request), request.getOperator());

        if (request.getStatus() != null && (sourceWins || allowed(mergeFields, "status"))
                && !request.getStatus().equalsIgnoreCase(existing.getStatus())
                && UserStatusFlow.canTransit(existing.getStatus(), request.getStatus().toUpperCase())) {
            changeStatus(tenantId, existing.getId(), request.getStatus(), "身份源同步", request.getOperator());
        }
        boolean orgTouched = (request.getPrimaryOrgId() != null || request.getOrgIds() != null)
                && (sourceWins || allowed(mergeFields, "primaryOrgId") || allowed(mergeFields, "orgIds"));
        if (orgTouched) {
            List<Long> orgIds = request.getOrgIds() != null
                    ? request.getOrgIds()
                    : mergeOrgIds(null, request.getPrimaryOrgId());
            if (request.getMembershipOrigin() == null || request.getMembershipOrigin().isBlank()) {
                // 调用方未声明来源域（SCIM 等）：维持全域覆盖语义
                bindOrgs(tenantId, existing.getId(), orgIds, request.getPrimaryOrgId());
            } else {
                // 只在自身域内对齐：上一轮同步建立的权威归属不得被一次登录清除，
                // 同理某个源将用户移出部门时，不得移除其它源或管理员手工维护的行
                alignOrgsOfOrigin(tenantId, existing.getId(), orgIds, request.getPrimaryOrgId(),
                        request.getMembershipOrigin(), true);
            }
        }
        if (request.getRawPassword() != null && !request.getRawPassword().isBlank()) {
            try {
                passwordService.setInitialPassword(tenantId, existing.getId(), request.getRawPassword(),
                        true, request.getOperator());
            } catch (BizException e) {
                log.warn("sync password rejected by policy for user {}: {}", existing.getId(), e.getMessage());
            }
        }
        audit(tenantId, "user.sync_updated", existing.getId(), existing.getUsername(), AuditResult.SUCCESS,
                Map.of("strategy", strategy));
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_UPDATED, tenantId)
                .with("userId", existing.getId())
                .with("username", existing.getUsername())
                .with("source", "sync")
                .with("strategy", strategy));
        return existing.getId();
    }

    private boolean allowed(Set<String> mergeFields, String field) {
        return mergeFields != null && mergeFields.contains(field);
    }

    /**
     * 「这一列要清空」的判定：null 与只含空白字符的字符串都算。必须带上字符串这一半：antd 输入框
     * 被清空后提交的是 {@code ""} 而不是 null，只判 null 会让控制台删手机号这条最常走的路静默失效。
     * {@code birthDate}/{@code hireDate} 这类日期字段清空后前端传 null，一并覆盖。
     */
    private static boolean isBlank(Object value) {
        return value == null || (value instanceof String text && text.isBlank());
    }

    /**
     * 将可清空的列显式 {@code SET NULL}。这是清空列的<b>唯一</b>途径：全局 NOT_NULL 更新策略下
     * {@code updateById} 会将实体上为 null 的字段从 SET 子句中剔除。
     * @param clearable 本次调用<b>有权</b>清空的字段名。为 null 或空表示不提供该区分，直接返回。
     * @param values    本次调用<b>确实提供了</b>的列及其请求值。键集是提供范围的权威依据，缺键表示
     *                  未提供，绝不清空；同步路径的 {@link UserWritePort.UserUpsertRequest}
     *                  只带 14 个可清空列中的 8 个，其余 6 个必须原样保留。
     * @param operator  写入 {@code updated_by} 的操作人；同步取 {@code request.getOperator()}，
     *                  定时任务线程没有安全上下文，取不到时为 null。
     */
    private void clearUserColumns(Long tenantId, Long userId, Set<String> clearable,
                                  Map<String, Object> values, String operator) {
        if (clearable == null || clearable.isEmpty()) {
            return;
        }
        Set<String> toClear = new LinkedHashSet<>();
        for (Map.Entry<String, Object> entry : values.entrySet()) {
            String field = entry.getKey();
            if (CLEARABLE_USER_FIELDS.contains(field) && clearable.contains(field) && isBlank(entry.getValue())) {
                toClear.add(field);
            }
        }
        if (toClear.isEmpty()) {
            return;
        }
        userMapper.update(null, userClearWrapper(tenantId, userId, toClear, operator));
    }

    /**
     * 清空语句本体。包可见以便同包测试断言哪些列实际进入 SET 子句，无需 Spring 上下文或数据库。
     * {@code update(null, wrapper)} 不带实体，自动填充不触发：{@code updated_at} 由 DDL 上的
     * {@code ON UPDATE CURRENT_TIMESTAMP} 维护，{@code updated_by} 没有对应机制，必须显式 SET，且仅在能取得
     * 操作人时 SET，无条件写 null 会清除该列。
     */
    LambdaUpdateWrapper<UserEntity> userClearWrapper(Long tenantId, Long userId, Set<String> toClear, String operator) {
        return new LambdaUpdateWrapper<UserEntity>()
                .eq(UserEntity::getId, userId)
                .eq(UserEntity::getTenantId, tenantId)
                .set(toClear.contains("email"), UserEntity::getEmail, null)
                .set(toClear.contains("mobile"), UserEntity::getMobile, null)
                .set(toClear.contains("nickname"), UserEntity::getNickname, null)
                .set(toClear.contains("displayName"), UserEntity::getDisplayName, null)
                .set(toClear.contains("realName"), UserEntity::getRealName, null)
                .set(toClear.contains("avatar"), UserEntity::getAvatar, null)
                .set(toClear.contains("gender"), UserEntity::getGender, null)
                .set(toClear.contains("birthDate"), UserEntity::getBirthDate, null)
                .set(toClear.contains("timezone"), UserEntity::getTimezone, null)
                .set(toClear.contains("employeeNo"), UserEntity::getEmployeeNo, null)
                .set(toClear.contains("jobTitle"), UserEntity::getJobTitle, null)
                .set(toClear.contains("hireDate"), UserEntity::getHireDate, null)
                .set(toClear.contains("leaveDate"), UserEntity::getLeaveDate, null)
                .set(toClear.contains("remark"), UserEntity::getRemark, null)
                .set(UserEntity::getUpdatedAt, LocalDateTime.now())
                .set(operator != null, UserEntity::getUpdatedBy, operator);
    }

    /** 控制台 / CSV 导入路径：实体上带着全部 14 个可清空列的本次请求值。 */
    private static Map<String, Object> clearableValuesOf(UserEntity update) {
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("email", update.getEmail());
        values.put("mobile", update.getMobile());
        values.put("nickname", update.getNickname());
        values.put("displayName", update.getDisplayName());
        values.put("realName", update.getRealName());
        values.put("avatar", update.getAvatar());
        values.put("gender", update.getGender());
        values.put("birthDate", update.getBirthDate());
        values.put("timezone", update.getTimezone());
        values.put("employeeNo", update.getEmployeeNo());
        values.put("jobTitle", update.getJobTitle());
        values.put("hireDate", update.getHireDate());
        values.put("leaveDate", update.getLeaveDate());
        values.put("remark", update.getRemark());
        return values;
    }

    /**
     * 同步路径：{@link UserWritePort.UserUpsertRequest} 只带 14 个可清空列里的这 9 个，
     * 其余 5 个（gender/birthDate/timezone/leaveDate/remark）刻意<b>不放键</b>——缺键在
     * {@link #clearUserColumns} 里等于「源没提」，本地值原样保留。这 5 个也不在
     * {@code FieldMapper.SUPPORTED_TARGETS} 里，同步没有对应的映射目标。
     */
    private static Map<String, Object> clearableValuesOf(UserWritePort.UserUpsertRequest request) {
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("email", request.getEmail());
        values.put("mobile", request.getMobile());
        values.put("nickname", request.getNickname());
        values.put("displayName", request.getDisplayName());
        values.put("realName", request.getRealName());
        values.put("avatar", request.getAvatar());
        values.put("employeeNo", request.getEmployeeNo());
        values.put("jobTitle", request.getJobTitle());
        values.put("hireDate", request.getHireDate());
        return values;
    }

    /**
     * 同步路径的可清空集合 = 映射规则<b>显式列出</b>的字段 ∩ {@link #CLEARABLE_USER_FIELDS}，
     * 再叠加与赋值完全相同的 {@code sourceWins || allowed(mergeFields, …)} 条件。条件必须一致，否则
     * FIELD_MERGE 下会出现本轮未合并 email 却因源侧 email 为空而清除本地 email。
     * 未配置映射规则时 {@code governedFields} 为空集合，此处同样返回空集合、完全不清空：只有明确配置字段
     * 映射的身份源才具备清空语义，因为只有它们能证明连接器读取了该列且值为空。
     */
    private Set<String> clearableFromSource(UserWritePort.UserUpsertRequest request, boolean sourceWins,
                                            Set<String> mergeFields) {
        Set<String> governed = request.getGovernedFields();
        if (governed == null || governed.isEmpty()) {
            return Set.of();
        }
        Set<String> clearable = new LinkedHashSet<>();
        for (String field : CLEARABLE_USER_FIELDS) {
            if (governed.contains(field) && (sourceWins || allowed(mergeFields, field))) {
                clearable.add(field);
            }
        }
        return clearable;
    }

    @Transactional(rollbackFor = Exception.class)
    public void markMissingInSource(Long tenantId, Long userId, Long idSourceId) {
        UserEntity user = requireUser(tenantId, userId);
        Map<String, Object> extra = new LinkedHashMap<>(JsonUtils.toMap(user.getExtra()));
        Map<String, Object> marker = new LinkedHashMap<>();
        marker.put("idSourceId", idSourceId);
        marker.put("markedAt", LocalDateTime.now().toString());
        extra.put("missingInSource", marker);
        UserEntity update = new UserEntity();
        update.setId(userId);
        update.setExtra(JsonUtils.toJson(extra));
        userMapper.updateById(update);
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.SYNC)
                .eventType("user.missing_in_source")
                .targetType("USER")
                .targetId(String.valueOf(userId))
                .targetName(user.getUsername())
                .detail(Map.of("idSourceId", idSourceId == null ? "" : idSourceId))
                .build());
        eventPublisher.publish(IdentityEvent.of("user.missing_in_source", tenantId)
                .with("userId", userId).with("idSourceId", idSourceId));
    }

    /**
     * 标记自助注册来源并回填联系方式验证结果。nxi_user 没有注册来源列，沿用 markMissingInSource
     * 的方式写入 extra JSON；不得使用 external_id / id_source_id，那是身份源同步语义，写入后
     * 自助注册账号会被识别为同步账号。
     */
    @Transactional(rollbackFor = Exception.class)
    public void markSelfRegistered(Long tenantId, Long userId, Map<String, Object> registration,
                                   boolean emailVerified, boolean mobileVerified) {
        UserEntity user = requireUser(tenantId, userId);
        Map<String, Object> extra = new LinkedHashMap<>(JsonUtils.toMap(user.getExtra()));
        extra.put("registration", registration == null ? Map.of() : registration);

        UserEntity update = new UserEntity();
        update.setId(userId);
        update.setExtra(JsonUtils.toJson(extra));
        // update-strategy=not_null，只有真正验证过的通道才写 1，其余列保持不动
        update.setEmailVerified(emailVerified ? Integer.valueOf(1) : null);
        update.setMobileVerified(mobileVerified ? Integer.valueOf(1) : null);
        userMapper.updateById(update);
    }

    // ============================== CSV 导入 / 导出 ==============================

    /**
     * 逐行导入，每行独立成一个事务。<b>刻意不</b>加 {@code @Transactional}：整份文件一个事务会使数千行
     * 的表格全程占用一条连接与一个快照，也使逐行报错失去意义；行内失败还会留下部分写入并随其它行一起
     * 提交。{@link #importRow} 的更新分支是 {@code update} → {@code changeStatus} →
     * {@code setInitialPassword} 三步，状态流转被拒时资料已落库、口令未重置，报告却记为失败；
     * 新建分支同理，部分完成的用户留在库中，下一轮导入会按已存在走更新分支。
     *
     * <p>行内事务使用 {@link TransactionTemplate} 而非给 {@code importRow} 加 {@code REQUIRES_NEW}：
     * 后者对自调用无效（{@code importRow}、{@code create}、{@code update} 全是 {@code this.} 调用，
     * 不经代理）。模板默认 REQUIRED，此处没有外层事务，每行各自开启一个事务、失败只回滚自身。计数不会因回滚
     * 错乱：{@code created}/{@code updated} 的自增位于 {@code importRow} 最后一句，抛异常时不会执行；
     * {@code total} 与 {@code addError} 都在事务之外。</p>
     */
    public ImportResult importCsv(Long tenantId, MultipartFile file) {
        ImportResult result = new ImportResult();
        if (file == null || file.isEmpty()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "导入文件不能为空");
        }
        Map<String, Long> orgIdByCode = new LinkedHashMap<>();
        orgMapper.selectList(new LambdaQueryWrapper<OrgEntity>()
                        .eq(OrgEntity::getTenantId, tenantId)
                        .select(OrgEntity::getId, OrgEntity::getCode))
                .forEach(org -> orgIdByCode.put(org.getCode(), org.getId()));

        try (InputStreamReader reader = new InputStreamReader(file.getInputStream(), StandardCharsets.UTF_8);
             CSVParser parser = CSVFormat.DEFAULT.builder()
                     .setHeader()
                     .setSkipHeaderRecord(true)
                     .setIgnoreEmptyLines(true)
                     .setTrim(true)
                     .build()
                     .parse(reader)) {
            int rowNum = 1;
            for (CSVRecord record : parser) {
                rowNum++;
                result.setTotal(result.getTotal() + 1);
                try {
                    transactionTemplate.executeWithoutResult(
                            status -> importRow(tenantId, record, orgIdByCode, result));
                } catch (BizException e) {
                    result.addError(rowNum, e.getMessage());
                } catch (Exception e) {
                    result.addError(rowNum, "导入失败: " + e.getMessage());
                }
            }
        } catch (IOException e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "CSV 文件解析失败: " + e.getMessage(), e);
        }
        audit(tenantId, "user.import", null, file.getOriginalFilename(), AuditResult.SUCCESS,
                Map.of("total", result.getTotal(), "created", result.getCreated(),
                        "updated", result.getUpdated(), "failed", result.getFailed()));
        return result;
    }

    private void importRow(Long tenantId, CSVRecord record, Map<String, Long> orgIdByCode, ImportResult result) {
        String username = get(record, "username");
        if (username == null || username.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "username 不能为空");
        }
        Map<String, Object> attributes = new LinkedHashMap<>();
        for (String header : record.toMap().keySet()) {
            if (!IMPORT_BASE_COLUMNS.contains(header)) {
                String value = get(record, header);
                if (value != null && !value.isBlank()) {
                    attributes.put(header, value);
                }
            }
        }
        Long orgId = null;
        String orgCode = get(record, "org_code");
        if (orgCode != null && !orgCode.isBlank()) {
            orgId = orgIdByCode.get(orgCode);
            if (orgId == null) {
                throw new BizException(ErrorCode.ORG_NOT_FOUND, "组织编码不存在: " + orgCode);
            }
        }
        UserEntity existing = findByUsername(tenantId, username);
        String initialPassword = get(record, "initial_password");
        String passwordHash = get(record, "password_hash");
        boolean hashImport = passwordHash != null && !passwordHash.isBlank();
        if (hashImport && initialPassword != null && !initialPassword.isBlank()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "initial_password 与 password_hash 不能同时给值：前者按当前算法重新哈希并要求改口令，"
                            + "后者原样迁入存量哈希且不改口令，两个都填无法判断该用哪一个");
        }
        if (existing == null) {
            UserCreateRequest create = new UserCreateRequest();
            create.setUsername(username);
            create.setEmail(get(record, "email"));
            create.setMobile(get(record, "mobile"));
            create.setMobileCountryCode(get(record, "mobile_country_code"));
            create.setNickname(get(record, "nickname"));
            create.setDisplayName(get(record, "display_name"));
            create.setRealName(get(record, "real_name"));
            create.setGender(get(record, "gender"));
            create.setBirthDate(parseDate(get(record, "birth_date")));
            create.setEmployeeNo(get(record, "employee_no"));
            create.setJobTitle(get(record, "job_title"));
            create.setHireDate(parseDate(get(record, "hire_date")));
            create.setUserType(get(record, "user_type"));
            create.setStatus(get(record, "status"));
            create.setPrimaryOrgId(orgId);
            create.setRemark(get(record, "remark"));
            create.setAttributes(attributes);
            create.setRawPassword(hashImport ? null : initialPassword);
            // 迁入存量哈希的目的就是让用户带着原口令继续登录，不能被「模板里有 initial_password
            // 这一列」那条规则连带标记成首次登录必须改口令。
            create.setMustChangePassword(!hashImport && initialPassword != null);
            Long createdId = create(tenantId, create);
            if (hashImport) {
                passwordService.importHashedPassword(tenantId, createdId,
                        get(record, "password_algorithm"), passwordHash,
                        get(record, "password_salt"), SecurityUtils.currentUsername());
            }
            result.setCreated(result.getCreated() + 1);
        } else {
            UserUpdateRequest updateRequest = new UserUpdateRequest();
            updateRequest.setEmail(get(record, "email"));
            updateRequest.setMobile(get(record, "mobile"));
            updateRequest.setMobileCountryCode(get(record, "mobile_country_code"));
            updateRequest.setNickname(get(record, "nickname"));
            updateRequest.setDisplayName(get(record, "display_name"));
            updateRequest.setRealName(get(record, "real_name"));
            updateRequest.setGender(get(record, "gender"));
            updateRequest.setBirthDate(parseDate(get(record, "birth_date")));
            updateRequest.setEmployeeNo(get(record, "employee_no"));
            updateRequest.setJobTitle(get(record, "job_title"));
            updateRequest.setHireDate(parseDate(get(record, "hire_date")));
            updateRequest.setUserType(get(record, "user_type"));
            updateRequest.setPrimaryOrgId(orgId);
            updateRequest.setRemark(get(record, "remark"));
            if (!attributes.isEmpty()) {
                updateRequest.setAttributes(attributes);
            }
            // 可清空集合来自这份文件真实的表头，不是 IMPORT_BASE_COLUMNS 的全集：
            // 文件里没出现的列是「这份表格对它沉默」，出现的空单元格才是「导入的人要清掉它」。
            Set<String> clearable = new LinkedHashSet<>();
            for (String header : record.toMap().keySet()) {
                String field = CLEARABLE_FIELD_BY_HEADER.get(header);
                if (field != null) {
                    clearable.add(field);
                }
            }
            update(tenantId, existing.getId(), updateRequest, clearable);
            String status = get(record, "status");
            if (status != null && !status.isBlank() && !status.equalsIgnoreCase(existing.getStatus())) {
                changeStatus(tenantId, existing.getId(), status, "CSV 导入", SecurityUtils.currentUsername());
            }
            if (hashImport) {
                passwordService.importHashedPassword(tenantId, existing.getId(),
                        get(record, "password_algorithm"), passwordHash,
                        get(record, "password_salt"), SecurityUtils.currentUsername());
            } else if (initialPassword != null && !initialPassword.isBlank()) {
                passwordService.setInitialPassword(tenantId, existing.getId(), initialPassword, true,
                        SecurityUtils.currentUsername());
            }
            result.setUpdated(result.getUpdated() + 1);
        }
    }

    public void exportCsv(Long tenantId, UserQuery query, OutputStream outputStream) {
        boolean allowUnmasked = Boolean.TRUE.equals(query.getUnmasked())
                && (SecurityUtils.isPlatformAdmin() || SecurityUtils.isTenantAdmin());
        List<String> attrKeys = attributeService.knownFieldKeys(tenantId);
        List<String> headers = new ArrayList<>(List.of(
                "id", "username", "email", "email_verified", "mobile", "mobile_verified",
                "nickname", "display_name", "real_name", "gender", "employee_no", "job_title",
                "hire_date", "primary_org_id", "primary_org_name", "status", "user_type",
                "last_login_at", "created_at", "remark"));
        headers.addAll(attrKeys);

        CSVFormat format = CSVFormat.DEFAULT.builder().setHeader(headers.toArray(new String[0])).build();
        try (Writer writer = new OutputStreamWriter(outputStream, StandardCharsets.UTF_8);
             CSVPrinter printer = new CSVPrinter(writer, format)) {
            long pageNum = 1;
            while (true) {
                query.setPageNum(pageNum);
                query.setPageSize(500);
                query.setUnmasked(allowUnmasked);
                PageResult<UserVO> page = page(tenantId, query, "csv_export");
                for (UserVO vo : page.getRecords()) {
                    Map<String, Object> attrs = vo.getAttributes() == null ? Map.of() : vo.getAttributes();
                    List<Object> row = new ArrayList<>(List.of(
                            vo.getId(), vo.getUsername(),
                            nullToEmpty(vo.getEmail()), vo.getEmailVerified() ? 1 : 0,
                            nullToEmpty(vo.getMobile()), vo.getMobileVerified() ? 1 : 0,
                            nullToEmpty(vo.getNickname()), nullToEmpty(vo.getDisplayName()),
                            nullToEmpty(vo.getRealName()), nullToEmpty(vo.getGender()),
                            nullToEmpty(vo.getEmployeeNo()), nullToEmpty(vo.getJobTitle()),
                            vo.getHireDate() == null ? "" : vo.getHireDate().toString(),
                            vo.getPrimaryOrgId() == null ? "" : vo.getPrimaryOrgId(),
                            nullToEmpty(vo.getPrimaryOrgName()), nullToEmpty(vo.getStatus()),
                            nullToEmpty(vo.getUserType()),
                            vo.getLastLoginAt() == null ? "" : vo.getLastLoginAt().toString(),
                            vo.getCreatedAt() == null ? "" : vo.getCreatedAt().toString(),
                            nullToEmpty(vo.getRemark())));
                    for (String key : attrKeys) {
                        Object value = attrs.get(key);
                        row.add(value == null ? "" : String.valueOf(value));
                    }
                    printer.printRecord(row);
                }
                if (pageNum >= page.getPages() || page.getRecords().isEmpty()) {
                    break;
                }
                pageNum++;
            }
            printer.flush();
        } catch (IOException e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "导出 CSV 失败: " + e.getMessage(), e);
        }
        audit(tenantId, "user.export", null, null, AuditResult.SUCCESS, null);
    }

    // ============================== 本人自助维护：头像与联系方式 ==============================

    /**
     * 写入头像地址。存的必须是 {@code AssetService.rawUrl(objectKey)} 给出的永久代理路径，
     * <b>不能</b>是 {@code AssetVO.url}——后者在对象存储下是 7 天有效期的预签名地址，一周后所有头像
     * 集体失效，还会顺着 OIDC {@code picture} 声明把过期地址下发给每一个依赖方。
     */
    public void updateAvatar(Long tenantId, Long userId, String avatarUrl) {
        UserEntity user = requireUser(tenantId, userId);
        String value = emptyToNull(avatarUrl);
        if (value == null) {
            // 静默把 avatar 写成 NULL 会变成「上传头像反而删掉头像」，当场拒绝
            throw new BizException(ErrorCode.BAD_REQUEST, "头像地址为空，移除头像请调用清除接口");
        }
        requireFits(value, AVATAR_MAX_LENGTH, "头像地址");
        userMapper.update(null, avatarWrapper(tenantId, userId, value, SecurityUtils.currentUsername()));
        audit(tenantId, "user.avatar_updated", userId, user.getUsername(), AuditResult.SUCCESS, null);
    }

    /** 移除头像。复用 {@link #userClearWrapper}，{@code avatar} 本来就在可清空词表里。 */
    public void clearAvatar(Long tenantId, Long userId) {
        UserEntity user = requireUser(tenantId, userId);
        userMapper.update(null, userClearWrapper(tenantId, userId, Set.of("avatar"), SecurityUtils.currentUsername()));
        audit(tenantId, "user.avatar_cleared", userId, user.getUsername(), AuditResult.SUCCESS, null);
    }

    /**
     * 发码<b>之前</b>的占用与长度预检，供 {@code ProfileController} 在下发验证码前调用：地址已被
     * 其它用户占用时无需发码。预检<b>不能替代</b>落库前的校验，两次调用之间地址可能被其它用户占用，
     * {@link #bindEmail} / {@link #bindMobile} 中的校验仍执行。
     */
    public void requireEmailAvailable(Long tenantId, Long userId, String email) {
        checkContactUnique(tenantId, requireContact(email, EMAIL_MAX_LENGTH, "邮箱"), null, userId);
    }

    /** 同 {@link #requireEmailAvailable}，针对手机号。 */
    public void requireMobileAvailable(Long tenantId, Long userId, String mobile) {
        checkContactUnique(tenantId, null, requireContact(mobile, MOBILE_MAX_LENGTH, "手机号"), userId);
    }

    /**
     * 绑定（或更换）邮箱。调用方必须<b>先</b>完成验证码校验：本方法直接把 {@code email_verified}
     * 落成 1，信任的就是「这个地址刚刚被证明可收信」。同租户内被占用即拒绝：{@code idx_user_email}
     * 是普通索引而不是唯一索引，这道校验是唯一防线。不吊销其它设备上的会话——绑定联系方式确实是接管
     * 账号的持久化手段，但换邮箱就把所有设备踢下线代价太大，补偿控制是 {@code user.contact_bound} 审计。
     */
    public void bindEmail(Long tenantId, Long userId, String email) {
        UserEntity user = requireUser(tenantId, userId);
        String value = requireContact(email, EMAIL_MAX_LENGTH, "邮箱");
        checkContactUnique(tenantId, value, null, userId);
        userMapper.update(null, bindEmailWrapper(tenantId, userId, value, SecurityUtils.currentUsername()));
        contactChanged(tenantId, user, "EMAIL", "user.contact_bound");
    }

    /**
     * 绑定（或更换）手机号。{@code mobile_country_code} 在 DDL 上是 {@code NOT NULL DEFAULT '+86'}，
     * 因此区号留空时沿用账号上已有的值，再留空才回落到 {@code +86}，绝不写 NULL。
     */
    public void bindMobile(Long tenantId, Long userId, String countryCode, String mobile) {
        UserEntity user = requireUser(tenantId, userId);
        String value = requireContact(mobile, MOBILE_MAX_LENGTH, "手机号");
        String code = emptyToNull(countryCode);
        if (code != null) {
            requireFits(code, COUNTRY_CODE_MAX_LENGTH, "手机区号");
        } else {
            code = emptyToNull(user.getMobileCountryCode());
        }
        checkContactUnique(tenantId, null, value, userId);
        userMapper.update(null, bindMobileWrapper(tenantId, userId, code == null ? "+86" : code, value,
                SecurityUtils.currentUsername()));
        contactChanged(tenantId, user, "MOBILE", "user.contact_bound");
    }

    /**
     * 解绑邮箱：显式 {@code SET email = NULL, email_verified = 0}。写 NULL 而不是空串：
     * 「忘记密码」按邮箱查人，空串会让所有解绑邮箱的账号撞在同一个键上。{@code email_verified}
     * 必须跟着归零，否则下次绑定前这一列还留着上一次的「已验证」。
     */
    public void unbindEmail(Long tenantId, Long userId) {
        UserEntity user = requireUser(tenantId, userId);
        userMapper.update(null, unbindEmailWrapper(tenantId, userId, SecurityUtils.currentUsername()));
        contactChanged(tenantId, user, "EMAIL", "user.contact_unbound");
    }

    /** 解绑手机号。区号列 {@code NOT NULL}，保持原值不动。 */
    public void unbindMobile(Long tenantId, Long userId) {
        UserEntity user = requireUser(tenantId, userId);
        userMapper.update(null, unbindMobileWrapper(tenantId, userId, SecurityUtils.currentUsername()));
        contactChanged(tenantId, user, "MOBILE", "user.contact_unbound");
    }

    /**
     * 联系方式变更的留痕。审计明细<b>只记渠道，不记地址本身</b>：地址已在 {@code nxi_user} 里、
     * 对有 {@code user:read} 的人可见，往哈希链里再抄一份只是多一处没有掩码的 PII 副本。
     */
    private void contactChanged(Long tenantId, UserEntity user, String channel, String eventType) {
        audit(tenantId, eventType, user.getId(), user.getUsername(), AuditResult.SUCCESS,
                Map.of("channel", channel));
        eventPublisher.publish(IdentityEvent.of(IdentityEvents.USER_UPDATED, tenantId)
                .with("userId", user.getId())
                .with("username", user.getUsername())
                .with("contact", channel));
    }

    private String requireContact(String value, int maxLength, String label) {
        String trimmed = emptyToNull(value);
        if (trimmed == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, label + "不能为空");
        }
        requireFits(trimmed, maxLength, label);
        return trimmed;
    }

    private void requireFits(String value, int maxLength, String label) {
        if (value.length() > maxLength) {
            throw new BizException(ErrorCode.BAD_REQUEST, label + "长度不能超过 " + maxLength + " 个字符");
        }
    }

    /**
     * 邮箱/手机号列在本次编辑中是否发生取值变化。{@code next} 为 null 有两种含义，由
     * {@code mayClear} 区分：控制台表单留空表示清除该值，CSV 导入未出现的列表示未提供。
     * 将后者视为清空会清除全租户的邮箱。
     */
    private static boolean contactReplaced(String current, String next, boolean mayClear) {
        if (next == null) {
            return mayClear && current != null;
        }
        return !next.equals(current);
    }

    /**
     * 本人自助更新的语句骨架：只修改调用方随后显式 {@code set} 的列。不使用 {@code updateById}：
     * 全局 {@code update-strategy: not_null} 会将实体上为 null 的字段从 SET 子句中剔除，
     * 因此无法完成解绑（写 NULL）。{@code update(null, wrapper)} 不带实体，自动填充不触发：
     * {@code updated_at} 有 DDL 上的 {@code ON UPDATE CURRENT_TIMESTAMP}，{@code updated_by} 没有，
     * 必须显式 SET，且仅在能取得操作人时 SET，无条件写 null 会清除该列。
     */
    private LambdaUpdateWrapper<UserEntity> selfUpdateWrapper(Long tenantId, Long userId, String operator) {
        return new LambdaUpdateWrapper<UserEntity>()
                .eq(UserEntity::getId, userId)
                .eq(UserEntity::getTenantId, tenantId)
                .set(UserEntity::getUpdatedAt, LocalDateTime.now())
                .set(operator != null, UserEntity::getUpdatedBy, operator);
    }

    /** 以下五个 builder 包可见，理由同 {@link #userClearWrapper}：让测试能断言真实插值出的 SET 子句。 */
    LambdaUpdateWrapper<UserEntity> avatarWrapper(Long tenantId, Long userId, String avatarUrl, String operator) {
        return selfUpdateWrapper(tenantId, userId, operator)
                .set(UserEntity::getAvatar, avatarUrl);
    }

    LambdaUpdateWrapper<UserEntity> bindEmailWrapper(Long tenantId, Long userId, String email, String operator) {
        return selfUpdateWrapper(tenantId, userId, operator)
                .set(UserEntity::getEmail, email)
                .set(UserEntity::getEmailVerified, 1);
    }

    LambdaUpdateWrapper<UserEntity> bindMobileWrapper(Long tenantId, Long userId, String countryCode,
                                                      String mobile, String operator) {
        return selfUpdateWrapper(tenantId, userId, operator)
                .set(UserEntity::getMobileCountryCode, countryCode)
                .set(UserEntity::getMobile, mobile)
                .set(UserEntity::getMobileVerified, 1);
    }

    LambdaUpdateWrapper<UserEntity> unbindEmailWrapper(Long tenantId, Long userId, String operator) {
        return selfUpdateWrapper(tenantId, userId, operator)
                .set(UserEntity::getEmail, null)
                .set(UserEntity::getEmailVerified, 0);
    }

    LambdaUpdateWrapper<UserEntity> unbindMobileWrapper(Long tenantId, Long userId, String operator) {
        return selfUpdateWrapper(tenantId, userId, operator)
                .set(UserEntity::getMobile, null)
                .set(UserEntity::getMobileVerified, 0);
    }

    // ============================== 内部方法 ==============================

    private void checkContactUnique(Long tenantId, String email, String mobile, Long excludeUserId) {
        if (email != null && !email.isBlank()) {
            Long count = userMapper.selectCount(new LambdaQueryWrapper<UserEntity>()
                    .eq(UserEntity::getTenantId, tenantId)
                    .eq(UserEntity::getEmail, email.trim())
                    .ne(excludeUserId != null, UserEntity::getId, excludeUserId));
            if (count != null && count > 0) {
                throw new BizException(ErrorCode.USER_EXISTS, "邮箱已被占用: " + email);
            }
        }
        if (mobile != null && !mobile.isBlank()) {
            Long count = userMapper.selectCount(new LambdaQueryWrapper<UserEntity>()
                    .eq(UserEntity::getTenantId, tenantId)
                    .eq(UserEntity::getMobile, mobile.trim())
                    .ne(excludeUserId != null, UserEntity::getId, excludeUserId));
            if (count != null && count > 0) {
                throw new BizException(ErrorCode.USER_EXISTS, "手机号已被占用: " + mobile);
            }
        }
    }

    private boolean canViewUnmasked(Long userId) {
        if (SecurityUtils.isPlatformAdmin() || SecurityUtils.isTenantAdmin()) {
            return true;
        }
        Long currentUserId = SecurityUtils.currentUserId();
        return currentUserId != null && currentUserId.equals(userId);
    }

    private List<Long> mergeOrgIds(List<Long> orgIds, Long primaryOrgId) {
        Set<Long> ids = new LinkedHashSet<>();
        if (primaryOrgId != null) {
            ids.add(primaryOrgId);
        }
        if (orgIds != null) {
            ids.addAll(orgIds);
        }
        return new ArrayList<>(ids);
    }

    private Map<Long, String> orgNameMap(Long tenantId, List<UserEntity> users) {
        Set<Long> orgIds = new LinkedHashSet<>();
        users.forEach(user -> {
            if (user.getPrimaryOrgId() != null) {
                orgIds.add(user.getPrimaryOrgId());
            }
        });
        Map<Long, String> names = new LinkedHashMap<>();
        if (orgIds.isEmpty()) {
            return names;
        }
        orgMapper.selectList(new LambdaQueryWrapper<OrgEntity>()
                        .eq(OrgEntity::getTenantId, tenantId)
                        .in(OrgEntity::getId, orgIds)
                        .select(OrgEntity::getId, OrgEntity::getName))
                .forEach(org -> names.put(org.getId(), org.getName()));
        return names;
    }

    private UserVO toVO(UserEntity user, boolean unmasked, Map<Long, String> orgNames) {
        UserVO vo = UserVO.from(user);
        vo.setPrimaryOrgName(user.getPrimaryOrgId() == null ? null : orgNames.get(user.getPrimaryOrgId()));
        Map<String, Object> attrs = JsonUtils.toMap(user.getAttributes());
        vo.setAttributes(attributeService.maskAttributes(user.getTenantId(), attrs, unmasked));
        return vo;
    }

    private String get(CSVRecord record, String column) {
        return record.isMapped(column) ? record.get(column) : null;
    }

    private LocalDate parseDate(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            return LocalDate.parse(value.trim());
        } catch (Exception e) {
            throw new BizException(ErrorCode.BAD_REQUEST, "日期格式不正确（期望 yyyy-MM-dd）: " + value);
        }
    }

    private String emptyToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private void audit(Long tenantId, String eventType, Long targetId, String targetName,
                       AuditResult result, Map<String, Object> detail) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.USER_ADMIN)
                .eventType(eventType)
                .targetType("USER")
                .targetId(targetId == null ? null : String.valueOf(targetId))
                .targetName(targetName)
                .result(result)
                .detail(detail)
                .build());
    }
}
