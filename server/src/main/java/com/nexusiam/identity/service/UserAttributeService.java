package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.dto.UserAttrSchemaSaveRequest;
import com.nexusiam.identity.dto.UserAttrSchemaVO;
import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import com.nexusiam.identity.mapper.UserAttrSchemaMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.support.MaskingUtils;
import com.nexusiam.meta.IamFieldOption;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * 用户扩展字段：Schema 管理 + 值校验（类型/必填/唯一/正则/枚举）+ 脱敏。
 */
@Service
@RequiredArgsConstructor
public class UserAttributeService {

    private final UserAttrSchemaMapper schemaMapper;
    private final UserMapper userMapper;
    private final AuditService auditService;
    private final IdentityEventPublisher eventPublisher;

    /**
     * 控制台列表。
     *
     * @param includeDisabled 是否带上已停用的定义。默认 {@code false}：这些字段不在表单与接口里，
     *                        摆在列表里大多数时候是噪音。但必须能查到 —— 否则停用之后就再也没有
     *                        改回来的入口，只能去库里改 status
     */
    public List<UserAttrSchemaVO> listSchemas(Long tenantId, boolean includeDisabled) {
        return schemas(tenantId, includeDisabled).stream().map(UserAttrSchemaVO::from).toList();
    }

    /** 全部定义，含已停用。 */
    private List<UserAttrSchemaEntity> schemas(Long tenantId, boolean includeDisabled) {
        return schemaMapper.selectList(new LambdaQueryWrapper<UserAttrSchemaEntity>()
                .eq(UserAttrSchemaEntity::getTenantId, tenantId)
                .eq(!includeDisabled, UserAttrSchemaEntity::getStatus, "ACTIVE")
                .orderByAsc(UserAttrSchemaEntity::getSortNo)
                .orderByAsc(UserAttrSchemaEntity::getId));
    }

    public List<UserAttrSchemaEntity> activeSchemas(Long tenantId) {
        return schemas(tenantId, false);
    }

    /**
     * 全部定义（含已停用<b>与已删除</b>），只给脱敏判定用。
     *
     * <p>字段停用后不再出现在表单与接口中，但<b>历史值仍留在用户的 attributes 中</b>。
     * 按启用清单执行脱敏时，这些值会因定义已停用而原样返回，
     * 标记 masked=1 的身份证号自停用起变为明文可见。因此脱敏与
     * 「哪些字段被还原」两个判定都依据全量定义。</p>
     *
     * <p>删除同理，且更不易察觉：{@code deleteSchema} 使用 {@code @TableLogic} 逻辑删除，
     * 定义行仍在库中、只是 {@code deleted=1}，用户的值未发生变化。若此处仍使用 BaseMapper，
     * 删除一个 masked=1 的字段定义即等同于一次性公开全租户该字段的历史值。</p>
     */
    public List<UserAttrSchemaEntity> maskSchemas(Long tenantId) {
        return schemaMapper.selectAllIncludingDeleted(tenantId);
    }

    @Transactional(rollbackFor = Exception.class)
    public Long createSchema(Long tenantId, UserAttrSchemaSaveRequest request) {
        Long exists = schemaMapper.selectCount(new LambdaQueryWrapper<UserAttrSchemaEntity>()
                .eq(UserAttrSchemaEntity::getTenantId, tenantId)
                .eq(UserAttrSchemaEntity::getFieldKey, request.getFieldKey()));
        if (exists != null && exists > 0) {
            throw new BizException(ErrorCode.CONFLICT, "扩展字段已存在: " + request.getFieldKey());
        }
        UserAttrSchemaEntity entity = new UserAttrSchemaEntity();
        entity.setTenantId(tenantId);
        applyRequest(entity, request);
        // 新建一律启用：状态只能通过 changeStatus 改，那条路会写带前后状态的审计
        entity.setStatus("ACTIVE");
        schemaMapper.insert(entity);
        audit(tenantId, "user_attr_schema.created", entity.getId(), entity.getFieldKey());
        eventPublisher.publish(IdentityEvent.of("user_attr_schema.created", tenantId)
                .with("fieldKey", entity.getFieldKey()));
        return entity.getId();
    }

    @Transactional(rollbackFor = Exception.class)
    public void updateSchema(Long tenantId, Long id, UserAttrSchemaSaveRequest request) {
        UserAttrSchemaEntity entity = requireSchema(tenantId, id);
        String requested = request.getStatus();
        if (requested != null && !requested.isBlank()
                && !requested.trim().equalsIgnoreCase(entity.getStatus())) {
            // 不能静默忽略，也不能默默改掉：前者让调用方以为停用生效了，后者会写出一条
            // 没有前因后果的状态变更。停用/启用是独立动作，有独立端点与审计
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "停用/启用请调用 POST /api/v1/user-attr-schemas/" + id + "/status："
                            + "只有那条路径会记录字段编码、前后状态与原因");
        }
        applyRequest(entity, request);
        schemaMapper.updateById(entity);
        audit(tenantId, "user_attr_schema.updated", id, entity.getFieldKey());
        eventPublisher.publish(IdentityEvent.of("user_attr_schema.updated", tenantId)
                .with("fieldKey", entity.getFieldKey()));
    }

    /**
     * 停用 / 恢复一个扩展字段。
     *
     * <p>停用的结果是不再出现在表单与接口中，但历史值仍留在用户的 attributes 中：
     * {@link #validate} 只读启用清单，因此停用后再提交该字段会返回「未定义的扩展字段」，
     * 而已存值不会丢失，也不会被新写入覆盖，恢复后立即重新可见。</p>
     *
     * <p>状态未变化时不写审计也不发事件：对已停用字段再次停用未改变任何事实，
     * 记录该操作会稀释实际生效的记录；调用方仍得到幂等的成功结果。</p>
     *
     * @param reason 必填。停用字段直接影响现有用户能否继续编辑，事后必须能确定操作者与原因
     */
    @Transactional(rollbackFor = Exception.class)
    public void changeStatus(Long tenantId, Long id, String status, String reason) {
        String target = status == null ? "" : status.trim().toUpperCase(Locale.ROOT);
        if (!"ACTIVE".equals(target) && !"DISABLED".equals(target)) {
            throw new BizException(ErrorCode.BAD_REQUEST, "状态只允许 ACTIVE 或 DISABLED: " + status);
        }
        if (reason == null || reason.isBlank()) {
            throw new BizException(ErrorCode.BAD_REQUEST, "请填写停用 / 恢复该字段的原因");
        }
        UserAttrSchemaEntity entity = requireSchema(tenantId, id);
        String from = entity.getStatus() == null ? "ACTIVE" : entity.getStatus().toUpperCase(Locale.ROOT);
        if (from.equals(target)) {
            return;
        }
        entity.setStatus(target);
        schemaMapper.updateById(entity);

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("fieldKey", entity.getFieldKey());
        detail.put("from", from);
        detail.put("to", target);
        detail.put("reason", reason.trim());
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType("user_attr_schema.status_changed")
                .action("user_attr_schema.status_changed")
                .targetType("USER_ATTR_SCHEMA")
                .targetId(String.valueOf(id))
                .targetName(entity.getFieldKey())
                .detail(detail)
                .build());
        eventPublisher.publish(IdentityEvent.of("user_attr_schema.status_changed", tenantId)
                .with("fieldKey", entity.getFieldKey())
                .with("status", target));
    }

    @Transactional(rollbackFor = Exception.class)
    public void deleteSchema(Long tenantId, Long id) {
        UserAttrSchemaEntity entity = requireSchema(tenantId, id);
        schemaMapper.deleteById(id);
        audit(tenantId, "user_attr_schema.deleted", id, entity.getFieldKey());
        eventPublisher.publish(IdentityEvent.of("user_attr_schema.deleted", tenantId)
                .with("fieldKey", entity.getFieldKey()));
    }

    public UserAttrSchemaVO getSchema(Long tenantId, Long id) {
        return UserAttrSchemaVO.from(requireSchema(tenantId, id));
    }

    /**
     * 按 Schema 校验并归一化扩展属性（全量校验，调用方需先合并已有值）。
     *
     * @param excludeUserId 唯一性校验时排除的用户，可为 null
     */
    public Map<String, Object> validate(Long tenantId, Map<String, Object> attributes, Long excludeUserId) {
        List<UserAttrSchemaEntity> schemas = activeSchemas(tenantId);
        Map<String, Object> attrs = attributes == null ? Map.of() : attributes;
        Map<String, Object> normalized = new LinkedHashMap<>();

        for (String key : attrs.keySet()) {
            boolean defined = schemas.stream().anyMatch(s -> s.getFieldKey().equals(key));
            if (!defined) {
                throw new BizException(ErrorCode.ATTR_SCHEMA_INVALID, "未定义的扩展字段: " + key);
            }
        }
        for (UserAttrSchemaEntity schema : schemas) {
            Object raw = attrs.get(schema.getFieldKey());
            boolean blank = raw == null || (raw instanceof String s && s.isBlank());
            if (blank) {
                if (Integer.valueOf(1).equals(schema.getRequired())) {
                    throw new BizException(ErrorCode.ATTR_SCHEMA_INVALID,
                            "扩展字段必填: " + schema.getFieldLabel());
                }
                if (raw == null) {
                    continue;
                }
                normalized.put(schema.getFieldKey(), null);
                continue;
            }
            Object value = normalizeValue(schema, raw);
            checkRegex(schema, value);
            checkUnique(tenantId, schema, value, excludeUserId);
            normalized.put(schema.getFieldKey(), value);
        }
        return normalized;
    }

    /** 读取脱敏：masked=1 的字段做掩码处理，unmasked=true 时返回原值。 */
    public Map<String, Object> maskAttributes(Long tenantId, Map<String, Object> attributes, boolean unmasked) {
        if (attributes == null || attributes.isEmpty() || unmasked) {
            return attributes == null ? Map.of() : attributes;
        }
        Map<String, Object> result = new LinkedHashMap<>(attributes);
        // 看全量定义而不是启用清单：字段停用后历史值仍在库里，掩码不能跟着一起失效
        for (UserAttrSchemaEntity schema : maskSchemas(tenantId)) {
            if (Integer.valueOf(1).equals(schema.getMasked()) && result.containsKey(schema.getFieldKey())) {
                result.put(schema.getFieldKey(), MaskingUtils.maskValue(result.get(schema.getFieldKey())));
            }
        }
        return result;
    }

    /**
     * 本次读取中本应被掩码、但因 unmasked=true 而回显原值的字段名。
     *
     * <p>判定条件与 {@link #maskAttributes} 逐字对齐，使审计记录的字段恰好是实际被还原的字段。
     * <b>只返回名称，不返回值</b>：本方法的唯一用途是为审计提供谁查看了哪些脱敏字段的
     * 证据，证据本身若再包含明文即构成第二条泄露路径。</p>
     *
     * <p>{@code null} 与空串必须排除：{@link MaskingUtils#maskValue} 对这两者原样返回，
     * 掩码前后无差别，不存在被还原的字段。将其记入审计等同于记录一次未发生的
     * 明文查看，每条假阳性都会降低真实记录的可信度。</p>
     */
    public List<String> maskedKeysPresent(Long tenantId, Map<String, Object> attributes) {
        if (attributes == null || attributes.isEmpty()) {
            return List.of();
        }
        List<String> keys = new ArrayList<>();
        for (UserAttrSchemaEntity schema : maskSchemas(tenantId)) {
            if (!Integer.valueOf(1).equals(schema.getMasked()) || !attributes.containsKey(schema.getFieldKey())) {
                continue;
            }
            Object value = attributes.get(schema.getFieldKey());
            if (value != null && !String.valueOf(value).isEmpty()) {
                keys.add(schema.getFieldKey());
            }
        }
        return keys;
    }

    private Object normalizeValue(UserAttrSchemaEntity schema, Object raw) {
        String type = schema.getFieldType() == null ? "STRING" : schema.getFieldType();
        try {
            return switch (type) {
                case "STRING" -> String.valueOf(raw);
                case "NUMBER" -> raw instanceof Number n ? n : new BigDecimal(String.valueOf(raw).trim());
                case "BOOLEAN" -> raw instanceof Boolean b ? b : Boolean.parseBoolean(String.valueOf(raw).trim());
                case "DATE" -> {
                    String text = String.valueOf(raw).trim();
                    yield LocalDate.parse(text).toString();
                }
                case "ENUM" -> {
                    String text = String.valueOf(raw);
                    List<String> options = JsonUtils.toStringList(schema.getEnumOptions());
                    if (!options.contains(text)) {
                        throw new BizException(ErrorCode.ATTR_SCHEMA_INVALID,
                                "扩展字段 " + schema.getFieldLabel() + " 的值不在可选范围内: " + text);
                    }
                    yield text;
                }
                case "JSON" -> raw;
                default -> throw new BizException(ErrorCode.ATTR_SCHEMA_INVALID,
                        "不支持的扩展字段类型: " + type);
            };
        } catch (BizException e) {
            throw e;
        } catch (NumberFormatException | DateTimeParseException e) {
            throw new BizException(ErrorCode.ATTR_SCHEMA_INVALID,
                    "扩展字段 " + schema.getFieldLabel() + " 的值类型不正确，期望 " + type);
        }
    }

    private void checkRegex(UserAttrSchemaEntity schema, Object value) {
        String regex = schema.getValidationRegex();
        if (regex == null || regex.isBlank() || !(value instanceof String s)) {
            return;
        }
        if (!Pattern.matches(regex, s)) {
            throw new BizException(ErrorCode.ATTR_SCHEMA_INVALID,
                    "扩展字段 " + schema.getFieldLabel() + " 的值不符合格式要求");
        }
    }

    private void checkUnique(Long tenantId, UserAttrSchemaEntity schema, Object value, Long excludeUserId) {
        if (!Integer.valueOf(1).equals(schema.getUniqueField())) {
            return;
        }
        long count = userMapper.countByAttributeValue(tenantId, schema.getFieldKey(),
                String.valueOf(value), excludeUserId == null ? 0L : excludeUserId);
        if (count > 0) {
            throw new BizException(ErrorCode.ATTR_SCHEMA_INVALID,
                    "扩展字段 " + schema.getFieldLabel() + " 的值已被其他用户使用: " + value);
        }
    }

    private void applyRequest(UserAttrSchemaEntity entity, UserAttrSchemaSaveRequest request) {
        entity.setFieldKey(request.getFieldKey());
        entity.setFieldLabel(request.getFieldLabel());
        entity.setFieldType(request.getFieldType());
        if ("ENUM".equals(request.getFieldType())) {
            List<String> options = request.getEnumOptions() == null ? List.of() : request.getEnumOptions();
            if (options.isEmpty()) {
                throw new BizException(ErrorCode.BAD_REQUEST, "ENUM 类型字段必须提供可选值");
            }
            entity.setEnumOptions(JsonUtils.toJson(options));
        } else {
            entity.setEnumOptions(null);
        }
        entity.setRequired(bool(request.getRequired()));
        entity.setUniqueField(bool(request.getUniqueField()));
        entity.setMasked(bool(request.getMasked()));
        entity.setEditableByUser(request.getEditableByUser() == null ? 1 : bool(request.getEditableByUser()));
        entity.setShowInProfile(request.getShowInProfile() == null ? 1 : bool(request.getShowInProfile()));
        entity.setShowOnRegister(bool(request.getShowOnRegister()));
        entity.setSortNo(request.getSortNo() == null ? 0 : request.getSortNo());
        if (request.getValidationRegex() != null && !request.getValidationRegex().isBlank()) {
            try {
                Pattern.compile(request.getValidationRegex());
            } catch (PatternSyntaxException e) {
                throw new BizException(ErrorCode.BAD_REQUEST, "校验正则语法错误: " + e.getMessage());
            }
            entity.setValidationRegex(request.getValidationRegex());
        } else {
            entity.setValidationRegex(null);
        }
        // 刻意不写 status：停用/启用只能走 changeStatus。新建时由调用方显式置 ACTIVE，
        // 编辑时保留库里原值 —— 从前那句「null 就当 ACTIVE」会让一个已停用的字段
        // 在任何人改一下描述之后静默复活，而控制台上根本看不到这个变化
    }

    private Integer bool(Boolean value) {
        return Boolean.TRUE.equals(value) ? 1 : 0;
    }

    private UserAttrSchemaEntity requireSchema(Long tenantId, Long id) {
        UserAttrSchemaEntity entity = id == null ? null : schemaMapper.selectOne(
                new LambdaQueryWrapper<UserAttrSchemaEntity>()
                        .eq(UserAttrSchemaEntity::getId, id)
                        .eq(UserAttrSchemaEntity::getTenantId, tenantId)
                        .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "扩展字段定义不存在: " + id);
        }
        return entity;
    }

    private void audit(Long tenantId, String eventType, Long targetId, String targetName) {
        auditService.record(AuditEvent.builder()
                .tenantId(tenantId)
                .category(AuditCategory.CONFIG)
                .eventType(eventType)
                .targetType("USER_ATTR_SCHEMA")
                .targetId(String.valueOf(targetId))
                .targetName(targetName)
                .build());
    }

    /** 合并已有属性与增量属性，增量中值为 null 的键表示删除。 */
    public Map<String, Object> merge(Map<String, Object> existing, Map<String, Object> incoming) {
        Map<String, Object> merged = new LinkedHashMap<>(existing == null ? Map.of() : existing);
        if (incoming == null) {
            return merged;
        }
        incoming.forEach((key, value) -> {
            if (value == null) {
                merged.remove(key);
            } else {
                merged.put(key, value);
            }
        });
        return merged;
    }

    /**
     * 编辑路径的统一入口：合并已有值、校验新值，并保住已停用字段的既有值。
     *
     * <p><b>为什么不能先 {@code merge} 再 {@code validate}。</b>合并结果里带着用户已存下的每一个键，
     * 而 {@link #validate} 只认启用清单 —— 一旦某个字段被停用，存过该字段的用户就再也保存不了：
     * 校验会拿着库里那份旧值报「未定义的扩展字段」。这与「停用不删数据、随时可恢复」正好相反，
     * 而且后果会扩散到每条写入路径（身份源同步、CSV 导入、开放 API 更新都会开始失败）。</p>
     *
     * <p>所以把停用键分成两半处理：<b>库里的旧值</b>原样留在结果里（不参与校验，也不会被覆盖），
     * <b>本次提交里出现的停用键</b>直接拒绝 —— 字段对表单与接口而言已经消失，静默接受会让
     * 调用方以为写入生效了。</p>
     *
     * <p>「停用」在这里含<b>删除</b>：{@code deleteSchema} 是逻辑删除，定义行与用户的值都还在，
     * 后果与停用完全一样，所以 {@link #disabledFieldKeys} 把两者一起算。</p>
     */
    public Map<String, Object> mergeAndValidate(Long tenantId, Map<String, Object> existing,
                                                Map<String, Object> incoming, Long excludeUserId) {
        return resolveAttributes(tenantId, existing, incoming, excludeUserId, true);
    }

    /**
     * {@code SOURCE_WINS} 同步策略用：启用字段整包替换（本地多出来但上游没有的一并去掉），
     * 停用字段的旧值仍然保留。
     *
     * <p>{@code SOURCE_WINS} 的语义是以源为准，因此不能像 {@link #mergeAndValidate} 那样
     * 保留库中多出的启用字段；但也不得清除停用字段的历史值，保留该值是本地管理员的暂停决定，
     * 不属于上游职责。</p>
     */
    public Map<String, Object> replaceAndValidate(Long tenantId, Map<String, Object> existing,
                                                  Map<String, Object> incoming, Long excludeUserId) {
        return resolveAttributes(tenantId, existing, incoming, excludeUserId, false);
    }

    private Map<String, Object> resolveAttributes(Long tenantId, Map<String, Object> existing,
                                                  Map<String, Object> incoming, Long excludeUserId,
                                                  boolean unionActive) {
        Map<String, Object> stored = existing == null ? Map.of() : existing;
        Map<String, Object> submitted = incoming == null ? Map.of() : incoming;
        Set<String> disabled = disabledFieldKeys(tenantId);
        for (String key : submitted.keySet()) {
            if (disabled.contains(key)) {
                throw new BizException(ErrorCode.ATTR_SCHEMA_INVALID,
                        "扩展字段已停用或已删除: " + key + "（该字段已从表单与接口移除，如需写入请先在自定义属性里恢复或重建）");
            }
        }
        Map<String, Object> retained = new LinkedHashMap<>();
        Map<String, Object> activeStored = new LinkedHashMap<>();
        stored.forEach((key, value) -> {
            if (disabled.contains(key)) {
                retained.put(key, value);
            } else {
                activeStored.put(key, value);
            }
        });
        Map<String, Object> result = new LinkedHashMap<>(validate(tenantId,
                unionActive ? merge(activeStored, submitted) : submitted, excludeUserId));
        retained.forEach(result::putIfAbsent);
        return result;
    }

    /**
     * 不能再编辑的字段键集合：停用<b>或删除</b>均计入。只影响能否继续编辑，不影响既有值。
     *
     * <p>必须包含已删除的定义。{@code deleteSchema} 是逻辑删除，用户 attributes 中该键仍存在；
     * 只按 {@code deleted=0} 的定义判定停用时，该键会被作为启用中的未知键送入
     * {@link #validate}，以「未定义的扩展字段」拒绝整次保存。删除一个字段定义后，
     * 存过该值的用户无法再保存，且影响扩散到身份源同步、CSV 导入、开放 API 每一条写入路径。
     * 该后果与 {@link #mergeAndValidate} 注释中针对停用所述的后果相同，删除路径同样必须覆盖。</p>
     */
    public Set<String> disabledFieldKeys(Long tenantId) {
        Set<String> keys = new LinkedHashSet<>();
        for (UserAttrSchemaEntity schema : schemaMapper.selectAllIncludingDeleted(tenantId)) {
            boolean deleted = schema.getDeleted() != null && schema.getDeleted() != 0;
            if (deleted || !"ACTIVE".equalsIgnoreCase(schema.getStatus())) {
                keys.add(schema.getFieldKey());
            }
        }
        return keys;
    }

    /** 供导入功能校验表头是否为合法字段。 */
    public List<String> knownFieldKeys(Long tenantId) {
        List<String> keys = new ArrayList<>();
        activeSchemas(tenantId).forEach(schema -> keys.add(schema.getFieldKey()));
        return keys;
    }

    // ============================== 字段目录 ==============================

    /**
     * 将一个扩展字段定义描述为字段目录中的候选项。
     *
     * <p>集中在此处而非各 provider 各写一份：显示名回落与 {@code field_type} → 控件类型的归一属于
     * 扩展字段自身的知识，四份独立实现会产生四种控件类型。同步器映射目标、CSV 导入表头、SAML 与 CAS 的
     * 属性释放都需列出本租户扩展字段，仅命名形式不同（{@code attributes.x} / {@code x} /
     * {@code attr.x}），因此名称由调用方给出。
     *
     * @param name 候选项名称，按消费方接受的命名形式给出
     * @param hint 简短说明，写明选择该项后的实际效果
     */
    public static IamFieldOption fieldOption(UserAttrSchemaEntity schema, String name, String hint) {
        String label = schema.getFieldLabel() == null || schema.getFieldLabel().isBlank()
                ? schema.getFieldKey()
                : schema.getFieldLabel();
        return IamFieldOption.custom(name, label, controlType(schema.getFieldType()), hint);
    }

    /**
     * {@code nxi_user_attr_schema.field_type} 的六种取值 → 字段目录的控件类型。
     *
     * <p>该列由 {@code UserAttrSchemaSaveRequest} 的 {@code @Pattern} 闭合成六种，
     * 所以 default 分支只在字段为 null（历史行）时走到。</p>
     */
    public static String controlType(String fieldType) {
        return switch (fieldType == null ? "STRING" : fieldType.trim().toUpperCase(Locale.ROOT)) {
            case "NUMBER" -> "number";
            case "BOOLEAN" -> "boolean";
            case "DATE" -> "date";
            case "ENUM" -> "select";
            case "JSON" -> "textarea";
            default -> "text";
        };
    }
}
