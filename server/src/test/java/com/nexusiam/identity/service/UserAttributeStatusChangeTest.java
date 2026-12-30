package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.dto.UserAttrSchemaSaveRequest;
import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import com.nexusiam.identity.mapper.UserAttrSchemaMapper;
import com.nexusiam.identity.mapper.UserMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 扩展字段的停用与恢复（纯 Mockito，无 Spring 上下文 / DB / Redis）。
 *
 * <p>停用与恢复必须同时满足可查询、可恢复与留痕三项要求：列表若只返回 ACTIVE 且表单不含状态字段，
 * 由脚本、同步或存量数据置为 DISABLED 的行将无法查看，也无法恢复。本类固定后两项：</p>
 *
 * <ul>
 *   <li><b>停用与恢复都写审计</b>，明细含字段编码、前后状态与原因：只记录变更而不记录变更前后取值与
 *       原因，事后无法判断该次启停是否正当；</li>
 *   <li><b>编辑保存不改变状态</b>：{@code status} 缺省视为 ACTIVE 时，修改字段描述会使已停用的
 *       字段静默恢复启用，且控制台不显示该变化；</li>
 *   <li><b>脱敏判定依据全量定义</b>：字段停用后历史值仍在用户的 attributes 中，若按启用清单执行脱敏，
 *       masked=1 的证件号自停用起变为明文可见。</li>
 * </ul>
 */
class UserAttributeStatusChangeTest {

    private static final Long TENANT = 7L;
    private static final Long OTHER_TENANT = 8L;
    private static final Long SCHEMA_ID = 41L;
    private static final String FIELD_KEY = "id_card";
    private static final String REASON = "字段迁移到新系统，先冻结录入";

    private UserAttrSchemaMapper schemaMapper;
    private AuditService auditService;
    private IdentityEventPublisher eventPublisher;
    private UserAttributeService service;

    /** LambdaQueryWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserAttrSchemaEntity.class);
    }

    @BeforeEach
    void setUp() {
        schemaMapper = mock(UserAttrSchemaMapper.class);
        auditService = mock(AuditService.class);
        eventPublisher = mock(IdentityEventPublisher.class);
        service = new UserAttributeService(schemaMapper, mock(UserMapper.class), auditService, eventPublisher);
    }

    // ============================== 停用 / 恢复 + 审计 ==============================

    @Test
    @DisplayName("停用一个启用中的字段：改状态、写审计（含前后状态与原因）、发事件")
    void disablingWritesTheTransitionAndTheReason() {
        when(schemaMapper.selectOne(any())).thenReturn(schema("ACTIVE"));

        service.changeStatus(TENANT, SCHEMA_ID, "disabled", REASON);

        ArgumentCaptor<UserAttrSchemaEntity> updated = ArgumentCaptor.forClass(UserAttrSchemaEntity.class);
        verify(schemaMapper).updateById(updated.capture());
        assertEquals("DISABLED", updated.getValue().getStatus());

        AuditEvent event = capturedEvent();
        assertEquals("user_attr_schema.status_changed", event.getEventType());
        assertEquals(AuditCategory.CONFIG, event.getCategory());
        assertEquals(TENANT, event.getTenantId());
        assertEquals("USER_ATTR_SCHEMA", event.getTargetType());
        assertEquals(String.valueOf(SCHEMA_ID), event.getTargetId());
        assertEquals(FIELD_KEY, event.getTargetName(),
                "targetName 记成字段编码，审计列表里才看得出是哪个字段被停用");
        assertEquals(FIELD_KEY, event.getDetail().get("fieldKey"));
        assertEquals("ACTIVE", event.getDetail().get("from"));
        assertEquals("DISABLED", event.getDetail().get("to"));
        assertEquals(REASON, event.getDetail().get("reason"));

        verify(eventPublisher).publish(any(IdentityEvent.class));
    }

    @Test
    @DisplayName("恢复一个已停用的字段：前后状态照实记录")
    void restoringRecordsTheReverseTransition() {
        when(schemaMapper.selectOne(any())).thenReturn(schema("DISABLED"));

        service.changeStatus(TENANT, SCHEMA_ID, "ACTIVE", "数据已迁移完成，恢复录入");

        Map<String, Object> detail = capturedEvent().getDetail();
        assertEquals("DISABLED", detail.get("from"));
        assertEquals("ACTIVE", detail.get("to"));
    }

    @Test
    @DisplayName("状态没变时是幂等成功：不写库、不写审计、不发事件")
    void aNoOpTransitionLeavesNoTrace() {
        when(schemaMapper.selectOne(any())).thenReturn(schema("DISABLED"));

        service.changeStatus(TENANT, SCHEMA_ID, "DISABLED", "再冻结一次");

        verify(schemaMapper, never()).updateById(any(UserAttrSchemaEntity.class));
        verify(auditService, never()).record(any());
        verify(eventPublisher, never()).publish(any(IdentityEvent.class));
    }

    @Test
    @DisplayName("拒绝状态取值非法时直接：不许把字段写成第三种状态")
    void anUnknownStatusIsRejected() {
        BizException error = assertThrows(BizException.class,
                () -> service.changeStatus(TENANT, SCHEMA_ID, "ARCHIVED", REASON));
        assertTrue(error.getMessage().contains("ACTIVE"));
        verify(auditService, never()).record(any());
    }

    @Test
    @DisplayName("拒绝不给原因就：审计里没有原因的那一条，事后无法判断是否正当")
    void aMissingReasonIsRejected() {
        assertThrows(BizException.class,
                () -> service.changeStatus(TENANT, SCHEMA_ID, "DISABLED", "  "));
        verify(schemaMapper, never()).updateById(any(UserAttrSchemaEntity.class));
    }

    @Test
    @DisplayName("其他租户的字段定义按不存在处理，也不留痕")
    void anotherTenantsSchemaIsNotReachable() {
        // requireSchema 用 tenantId 一起查，查不到就是这个异常；这里让仓储回 null 模拟
        when(schemaMapper.selectOne(any())).thenReturn(null);

        assertThrows(BizException.class, () -> service.changeStatus(OTHER_TENANT, SCHEMA_ID, "DISABLED", REASON));
        verify(auditService, never()).record(any());
    }

    // ============================== 编辑不改变状态 ==============================

    @Test
    @DisplayName("编辑保存不许夹带状态变更：拒绝并指向专用端点")
    void savingAnEditCannotSmuggleInAStatusChange() {
        when(schemaMapper.selectOne(any())).thenReturn(schema("DISABLED"));

        UserAttrSchemaSaveRequest request = saveRequest();
        request.setStatus("ACTIVE");

        BizException error = assertThrows(BizException.class,
                () -> service.updateSchema(TENANT, SCHEMA_ID, request));
        assertTrue(error.getMessage().contains("/status"),
                "错误信息必须给出正确的那条路，否则调用方只会反复重试同一个请求");
        verify(schemaMapper, never()).updateById(any(UserAttrSchemaEntity.class));
    }

    @Test
    @DisplayName("编辑保存不传状态时保留库里原值：已停用的字段不会因为改了个描述就复活")
    void savingAnEditKeepsTheStoredStatusWhenStatusIsOmitted() {
        when(schemaMapper.selectOne(any())).thenReturn(schema("DISABLED"));

        service.updateSchema(TENANT, SCHEMA_ID, saveRequest());

        ArgumentCaptor<UserAttrSchemaEntity> updated = ArgumentCaptor.forClass(UserAttrSchemaEntity.class);
        verify(schemaMapper).updateById(updated.capture());
        assertEquals("DISABLED", updated.getValue().getStatus(),
                "改字段描述把一个已停用的字段静默启用了：控制台上看不到这个变化，而它已经重新出现在新建用户的表单里");
    }

    // ============================== 停用之后用户还能不能保存 ==============================

    @Test
    @DisplayName("停用后，存过该字段的用户仍然能保存：旧值原样留着，不报「未定义的扩展字段」")
    void aDisabledFieldsStoredValueSurvivesAnEdit() {
        UserAttrSchemaEntity disabled = schema("DISABLED");
        UserAttrSchemaEntity active = schema("ACTIVE", "dept_ext");
        // 真实 SQL 的两个分支：带 status 条件时只回启用项，否则回全量
        stubSchemas(List.of(disabled, active), List.of(active));
        Map<String, Object> stored = new LinkedHashMap<>();
        stored.put(FIELD_KEY, "110101199001011234");
        stored.put("dept_ext", "old");

        Map<String, Object> result = service.mergeAndValidate(TENANT, stored, Map.of("dept_ext", "new"), 5L);

        assertEquals("110101199001011234", result.get(FIELD_KEY),
                "停用字段的旧值在保存时被清除，或被作为非法键拒绝：恢复后用户的历史值将丢失");
        assertEquals("new", result.get("dept_ext"), "启用字段的编辑必须照常生效");
    }

    @Test
    @DisplayName("显式提交停用字段被拒：字段对接口已经消失，静默接受会让调用方以为写进去了")
    void submittingADisabledFieldIsRejected() {
        when(schemaMapper.selectList(any())).thenReturn(List.of(schema("DISABLED")));
        when(schemaMapper.selectAllIncludingDeleted(TENANT)).thenReturn(List.of(schema("DISABLED")));

        BizException error = assertThrows(BizException.class, () -> service.mergeAndValidate(
                TENANT, Map.of(), Map.of(FIELD_KEY, "1"), null));

        assertTrue(error.getMessage().contains("已停用"),
                "错误信息要说清是「已停用」而不是「未定义」，否则管理员会去建一个同名字段");
    }

    @Test
    @DisplayName("不存在的键仍然被拒：放过停用键不等于放过拼错的键")
    void anUndefinedKeyIsStillRejected() {
        when(schemaMapper.selectList(any())).thenReturn(List.of(schema("DISABLED")));
        when(schemaMapper.selectAllIncludingDeleted(TENANT)).thenReturn(List.of(schema("DISABLED")));

        BizException error = assertThrows(BizException.class, () -> service.mergeAndValidate(
                TENANT, Map.of(), Map.of("no_such_field", "v"), null));

        assertTrue(error.getMessage().contains("未定义"),
                "停用判定把校验整体放过了：拼错的键会被静默写进 attributes");
    }

    // ============================== 脱敏不能跟着停用失效 ==============================

    @Test
    @DisplayName("脱敏查询不按启用状态过滤：停用字段的历史值仍然必须被掩码")
    void maskingLooksAtDisabledDefinitionsToo() {
        when(schemaMapper.selectAllIncludingDeleted(TENANT)).thenReturn(List.of(schema("DISABLED")));
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put(FIELD_KEY, "110101199001011234");

        Map<String, Object> masked = service.maskAttributes(TENANT, attributes, false);

        assertFalse("110101199001011234".equals(masked.get(FIELD_KEY)),
                "停用一个 masked=1 的字段之后，它的历史值变成了明文可见");
        assertTrue(String.valueOf(masked.get(FIELD_KEY)).contains("*"));

        // 固定回归点：脱敏使用不带 status / deleted 过滤的查询
        verify(schemaMapper).selectAllIncludingDeleted(TENANT);
        verify(schemaMapper, never()).selectList(any());
    }

    @Test
    @DisplayName("删除定义后用户仍能保存，历史值仍被掩码：逻辑删除不删值，判定就必须看得见被删的定义")
    void aDeletedFieldsStoredValueSurvivesAnEditAndStaysMasked() {
        UserAttrSchemaEntity deleted = schema("ACTIVE");
        deleted.setDeleted(1);
        UserAttrSchemaEntity active = schema("ACTIVE", "dept_ext");
        when(schemaMapper.selectAllIncludingDeleted(TENANT)).thenReturn(List.of(deleted, active));
        when(schemaMapper.selectList(any())).thenReturn(List.of(active));
        Map<String, Object> stored = new LinkedHashMap<>();
        stored.put(FIELD_KEY, "110101199001011234");
        stored.put("dept_ext", "old");

        Map<String, Object> result = service.mergeAndValidate(TENANT, stored, Map.of("dept_ext", "new"), 5L);

        assertEquals("110101199001011234", result.get(FIELD_KEY),
                "删掉定义把存过该值的用户锁死了：此后每次保存都报「未定义的扩展字段」，"
                        + "且扩散到身份源同步、CSV 导入、开放 API 每一条写入路径");
        assertEquals("new", result.get("dept_ext"), "启用字段的编辑必须照常生效");

        Map<String, Object> masked = service.maskAttributes(TENANT, result, false);
        assertTrue(String.valueOf(masked.get(FIELD_KEY)).contains("*"),
                "删掉一个 masked=1 的定义，等于把全租户该字段的历史值一次性解密");
    }

    @Test
    @DisplayName("列表默认只看启用，includeDisabled=true 时才不过滤状态")
    void theListOnlyFiltersStatusByDefault() {
        when(schemaMapper.selectList(any())).thenReturn(List.of(schema("ACTIVE")));

        service.listSchemas(TENANT, false);
        assertTrue(statusFilterApplied(), "默认列表必须只给启用中的字段");

        service.listSchemas(TENANT, true);
        assertFalse(statusFilterApplied(), "「包含已停用」开关必须实际返回停用记录");
    }

    @Test
    @DisplayName("审计明细里只有状态与原因，没有用户数据")
    void theAuditDetailCarriesNoAttributeValues() {
        when(schemaMapper.selectOne(any())).thenReturn(schema("ACTIVE"));

        service.changeStatus(TENANT, SCHEMA_ID, "DISABLED", REASON);

        String detail = JsonUtils.toJson(capturedEvent().getDetail());
        assertFalse(detail.contains("1101"), "启停动作与具体用户的值无关，明细里不该出现任何证件号");
    }

    // ============================== 桩 ==============================

    /** 按 wrapper 里有没有 status 条件，分别返回「仅启用」与「全量」两套定义。 */
    private void stubSchemas(List<UserAttrSchemaEntity> all, List<UserAttrSchemaEntity> activeOnly) {
        when(schemaMapper.selectList(any())).thenAnswer(invocation -> {
            @SuppressWarnings("unchecked")
            LambdaQueryWrapper<UserAttrSchemaEntity> wrapper = invocation.getArgument(0);
            return wrapper.getTargetSql().contains("status") ? activeOnly : all;
        });
        // 停用/删除判定与脱敏判定使用绕开 @TableLogic 的查询，不经 selectList
        when(schemaMapper.selectAllIncludingDeleted(TENANT)).thenReturn(all);
    }

    /** 上一次 selectList 的 wrapper 里有没有出现 status 这个条件。 */
    private boolean statusFilterApplied() {
        ArgumentCaptor<LambdaQueryWrapper<UserAttrSchemaEntity>> captor =
                ArgumentCaptor.forClass(LambdaQueryWrapper.class);
        verify(schemaMapper, org.mockito.Mockito.atLeastOnce()).selectList(captor.capture());
        // getTargetSql() 才会把条件里的 ? 真正拼成片段；只读 getParamNameValuePairs() 是空的
        return captor.getValue().getTargetSql().contains("status");
    }

    private static UserAttrSchemaEntity schema(String status) {
        return schema(status, FIELD_KEY);
    }

    private static UserAttrSchemaEntity schema(String status, String fieldKey) {
        UserAttrSchemaEntity schema = new UserAttrSchemaEntity();
        schema.setId(SCHEMA_ID);
        schema.setTenantId(TENANT);
        schema.setFieldKey(fieldKey);
        schema.setFieldLabel("身份证号");
        schema.setFieldType("STRING");
        schema.setMasked(1);
        schema.setStatus(status);
        schema.setSortNo(1);
        return schema;
    }

    private static UserAttrSchemaSaveRequest saveRequest() {
        UserAttrSchemaSaveRequest request = new UserAttrSchemaSaveRequest();
        request.setFieldKey(FIELD_KEY);
        request.setFieldLabel("身份证号（新描述）");
        request.setFieldType("STRING");
        request.setMasked(true);
        return request;
    }

    private AuditEvent capturedEvent() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        return captor.getValue();
    }
}
