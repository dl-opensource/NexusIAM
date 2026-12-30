package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.dto.UserQuery;
import com.nexusiam.identity.dto.UserVO;
import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserAttrSchemaMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;

/**
 * 扩展属性明文查看的审计语义（纯 Mockito，无 Spring 上下文 / DB / Redis）。
 *
 * <p>{@code GET /api/v1/users/{id}?unmasked=true} 是把 {@code masked=1} 的字段从
 * {@code 1***************4} 还原为完整身份证号的唯一开关，用户详情页提供对应入口。
 * 掩码用于限制该值的可见范围：还原不留痕迹时，掩码只能阻止偶然查看，被盗的客服账号可逐条
 * 读取全租户的证件号且事后无法追查。因此固定四项事实：<b>还原必留痕</b>、
 * <b>痕迹只含字段名不含值</b>、<b>无权限者既取不到值也不产生痕迹</b>、
 * <b>未实际还原任何字段时不产生记录</b>。
 *
 * <p>{@code maskedKeysPresent} 与 {@code maskAttributes} 的镜像断言是关键约束：审计记录哪些字段被
 * 还原由前者判断，实际还原由后者执行，两者不一致会漏记一次真实的明文查看，或记录一次未发生的
 * 查看。</p>
 */
class UserServiceUnmaskedReadAuditTest {

    private static final Long TENANT = 7L;
    private static final Long USER_ID = 31L;
    private static final Long ADMIN_ID = 99L;
    private static final String USERNAME = "zhangsan";

    private static final String ID_CARD = "110101199001011234";
    private static final String BANK_CARD = "6222020200112233445";
    private static final String PLAIN = "普通备注，没有标脱敏";

    private static final String EVENT_TYPE = "user.attributes_unmasked";
    private static final String BULK_EVENT_TYPE = "user.attributes_unmasked_bulk";

    private UserMapper userMapper;
    private UserAttrSchemaMapper schemaMapper;
    private AuditService auditService;
    private UserAttributeService attributeService;
    private UserService service;

    @BeforeEach
    void setUp() {
        userMapper = mock(UserMapper.class);
        schemaMapper = mock(UserAttrSchemaMapper.class);
        auditService = mock(AuditService.class);
        // 使用真实 UserAttributeService：本组断言的对象正是它与 UserService 之间的镜像约定，
        // 将其 mock 会移除该约定的判定依据，其余断言只作用于桩对象。
        attributeService = new UserAttributeService(schemaMapper, userMapper, auditService,
                mock(IdentityEventPublisher.class));
        service = new UserService(userMapper, mock(UserOrgMapper.class), mock(OrgMapper.class),
                mock(GroupMemberMapper.class), mock(OrgService.class), attributeService,
                mock(PasswordService.class), mock(PasswordPolicyService.class), mock(TenantService.class),
                auditService, mock(IdentityEventPublisher.class),
                new TransactionTemplate(mock(PlatformTransactionManager.class)),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));
        when(userMapper.selectOne(any())).thenReturn(stored());
        when(schemaMapper.selectList(any())).thenReturn(schemas());
        // 脱敏判定走的是不带 status / deleted 过滤的那条查询：停用或删除定义都不会删掉用户 attributes 里的值，
        // 按启用清单脱敏等于在停用那一刻把历史值解密。
        when(schemaMapper.selectAllIncludingDeleted(TENANT)).thenReturn(schemas());
    }

    @AfterEach
    void clearContexts() {
        // surefire 复用同一个 JVM 与同一条线程，任何一处泄漏都会让后面的用例莫名其妙地变成管理员
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    // ============================== 揭开必留痕 ==============================

    @Test
    @DisplayName("管理员明文查看脱敏字段：必须留下一条 user.attributes_unmasked 审计")
    void unmaskedReadOfAMaskedAttributeIsAudited() {
        loginAs(ADMIN_ID, true);

        service.get(TENANT, USER_ID, true);

        AuditEvent event = capturedEvent();
        assertEquals(EVENT_TYPE, event.getEventType());
        assertEquals(AuditCategory.USER_ADMIN, event.getCategory());
        assertEquals(AuditResult.SUCCESS, event.getResult());
        assertEquals(TENANT, event.getTenantId(),
                "协议端点之外的审计也一样要显式带租户：AuditService.enrich 的兜底会把缺租户的事件"
                        + "记到默认租户的哈希链上");
    }

    @Test
    @DisplayName("审计指向的是被查看的那个人，不是点按钮的那个人")
    void theAuditNamesTheSubjectNotTheActor() {
        loginAs(ADMIN_ID, true);

        service.get(TENANT, USER_ID, true);

        AuditEvent event = capturedEvent();
        assertEquals("USER", event.getTargetType());
        assertEquals(String.valueOf(USER_ID), event.getTargetId(),
                "targetId 记成了操作人的话，「这个用户的证件号被谁看过」就永远查不出来");
        assertEquals(USERNAME, event.getTargetName());
    }

    @Test
    @DisplayName("审计明细只记字段名与个数，绝不记值：证据本身不能再抄一份明文")
    void auditDetailNamesTheRevealedFieldsButNeverCarriesTheirValues() {
        loginAs(ADMIN_ID, true);

        service.get(TENANT, USER_ID, true);

        Map<String, Object> detail = capturedEvent().getDetail();
        assertEquals(List.of("idCard", "bankCard"), detail.get("revealedAttributes"));
        assertEquals(2, detail.get("revealedCount"));

        String serialized = JsonUtils.toJson(detail);
        assertFalse(serialized.contains(ID_CARD),
                "审计明细里出现了身份证号原文。哈希链是长期留存、可被审计员与运维批量读取的，"
                        + "把明文抄进去等于在掩码旁边又开了一份没有掩码的副本");
        assertFalse(serialized.contains(BANK_CARD), "同上：银行卡号也不能进审计明细");
        assertFalse(serialized.contains("1101"), "连明文的前缀片段也不该出现");
    }

    @Test
    @DisplayName("明文查看确实把原值还给了调用方，审计不是在给一件没发生的事留痕")
    void theUnmaskedReadReallyReturnsTheRawValues() {
        loginAs(ADMIN_ID, true);

        UserVO vo = service.get(TENANT, USER_ID, true);

        assertEquals(ID_CARD, vo.getAttributes().get("idCard"));
        assertEquals(BANK_CARD, vo.getAttributes().get("bankCard"));
        assertEquals(PLAIN, vo.getAttributes().get("note"), "没标脱敏的字段本来就一直是明文，不该被波及");
    }

    // ============================== 不揭开就不留痕 ==============================

    @Test
    @DisplayName("默认的脱敏读取不产生审计，而且值确实是掩过的")
    void maskedReadIsNotAuditedAndStillMasks() {
        loginAs(ADMIN_ID, true);

        UserVO vo = service.get(TENANT, USER_ID, false);

        verify(auditService, never()).record(any());
        assertNotEquals(ID_CARD, vo.getAttributes().get("idCard"),
                "unmasked=false 时必须仍然脱敏，否则这个参数就只是个摆设");
    }

    @Test
    @DisplayName("没有权限的人明文查看：既拿不到原值，也不该产生一条审计")
    void aCallerWhoMayNotUnmaskGetsNeitherTheValuesNorAnAuditRecord() {
        loginAs(ADMIN_ID, false);

        UserVO vo = service.get(TENANT, USER_ID, true);

        verify(auditService, never()).record(any());
        assertNotEquals(ID_CARD, vo.getAttributes().get("idCard"),
                "canViewUnmasked 拦下了这次请求，值必须仍然是掩过的");
    }

    @Test
    @DisplayName("没有任何安全上下文时按无权限处理：值掩着，也不留痕")
    void anonymousReadIsTreatedAsUnauthorised() {
        UserVO vo = service.get(TENANT, USER_ID, true);

        verify(auditService, never()).record(any());
        assertNotEquals(ID_CARD, vo.getAttributes().get("idCard"));
    }

    @Test
    @DisplayName("本人查看自己的记录是允许的，同样要留痕")
    void selfServiceUnmaskedReadIsAllowedAndAudited() {
        loginAs(USER_ID, false);

        UserVO vo = service.get(TENANT, USER_ID, true);

        assertEquals(ID_CARD, vo.getAttributes().get("idCard"));
        assertEquals(List.of("idCard", "bankCard"), capturedEvent().getDetail().get("revealedAttributes"));
    }

    @Test
    @DisplayName("一个脱敏字段都没有时不记审计：每次打开详情页都刷一条只会把日志泡成噪音")
    void unmaskedReadWithoutAnyMaskedValueIsNotAudited() {
        loginAs(ADMIN_ID, true);
        when(userMapper.selectOne(any())).thenReturn(storedWithoutMaskedValues());

        UserVO vo = service.get(TENANT, USER_ID, true);

        verify(auditService, never()).record(any());
        assertTrue(vo.getAttributes().isEmpty(),
                "该用户没有扩展属性，不应出现额外字段");
    }

    @Test
    @DisplayName("脱敏字段的值为 null 或空串时不记审计：掩码前后无差别，不存在被还原的字段")
    void nullAndBlankMaskedValuesAreNotReportedAsReveals() {
        loginAs(ADMIN_ID, true);
        when(userMapper.selectOne(any())).thenReturn(storedWithBlankMaskedValues());

        service.get(TENANT, USER_ID, true);

        verify(auditService, never()).record(any());
    }

    // ============================== 关键约束：两个方法必须互为镜像 ==============================

    @Test
    @DisplayName("maskedKeysPresent 列出的字段恰好是 maskAttributes 实际改动了值的字段")
    void maskedKeysPresentNamesExactlyTheFieldsMaskingWouldChange() {
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put("idCard", ID_CARD);            // 脱敏、有值 → 会被揭开
        attributes.put("bankCard", BANK_CARD);        // 脱敏、有值 → 会被还原
        attributes.put("emptyCard", "");              // 脱敏、空串 → 掩码原样返回，未还原
        attributes.put("nullCard", null);             // 脱敏、null → 同上
        attributes.put("oneChar", "x");               // 脱敏、单字符 → maskGeneric 改为 "x*"，确实还原
        attributes.put("zero", 0);                    // 脱敏、数字 0 → "0" 非空，会被掩码
        attributes.put("flag", false);                // 脱敏、布尔 → "false" 非空，会被掩码
        attributes.put("mail", "a@example.com");      // 脱敏、邮箱 → 走 maskEmail
        attributes.put("note", PLAIN);                // 未标脱敏 → 从不掩码
        attributes.put("undeclared", "schema 里没有这个键");   // 没有 schema → 从不掩码

        Map<String, Object> masked = attributeService.maskAttributes(TENANT, attributes, false);
        List<String> actuallyChanged = new ArrayList<>();
        for (Map.Entry<String, Object> entry : attributes.entrySet()) {
            Object before = entry.getValue();
            Object after = masked.get(entry.getKey());
            boolean changed = before == null ? after != null : !before.equals(after);
            if (changed) {
                actuallyChanged.add(entry.getKey());
            }
        }

        List<String> reported = attributeService.maskedKeysPresent(TENANT, attributes);
        assertEquals(actuallyChanged, reported,
                "审计列出的字段与实际被掩码的字段不一致。缺少的一侧表示一次明文查看未留痕，"
                        + "多出的一侧表示审计记录了未发生的操作");

        // 上面的 assertEquals 在两边同时为空时也会通过，因此在此固定其确实检出了字段
        assertEquals(List.of("idCard", "bankCard", "oneChar", "zero", "flag", "mail"), reported,
                "值形态判定已变更：emptyCard / nullCard 必须被排除（掩码原样返回），"
                        + "note / undeclared 必须被排除（未标记脱敏）");
    }

    @Test
    @DisplayName("没有扩展属性时两个方法都交白卷，不抛异常")
    void emptyAttributesAreHandledByBothMethods() {
        assertTrue(attributeService.maskedKeysPresent(TENANT, null).isEmpty());
        assertTrue(attributeService.maskedKeysPresent(TENANT, Map.of()).isEmpty());
        assertTrue(attributeService.maskAttributes(TENANT, null, false).isEmpty());
    }

    // ============================== 批量揭开（列表页） ==============================

    @Test
    @DisplayName("列表页批量揭开：只写一条 bulk 审计，不按行扇出，且记出规模")
    void bulkUnmaskedPageReadIsAuditedOnceWithItsScale() {
        loginAs(ADMIN_ID, true);
        when(userMapper.selectPage(any(), any())).thenReturn(threeRowPage());

        service.page(TENANT, unmaskedQuery());

        AuditEvent event = capturedEvent();
        assertEquals(BULK_EVENT_TYPE, event.getEventType(),
                "批量揭开必须有自己独立的事件类型：与单条揭开共用一个名字，审计员就没法从"
                        + "「看了一个人」里把「一次取走 500 个人」挑出来");
        assertEquals(AuditCategory.USER_ADMIN, event.getCategory());
        assertEquals(AuditResult.SUCCESS, event.getResult());
        assertEquals(TENANT, event.getTenantId());

        Map<String, Object> detail = event.getDetail();
        assertEquals(List.of("idCard", "bankCard"), detail.get("revealedAttributes"));
        assertEquals(2, detail.get("revealedUserCount"),
                "三行中只有两行持有脱敏值：该计数必须是被还原的用户数，而非返回的行数");
        assertEquals(3L, detail.get("matchedTotal"));
        assertEquals(1L, detail.get("pageNum"));
        assertEquals(20L, detail.get("pageSize"));
        assertEquals("user_list", detail.get("scope"));
    }

    @Test
    @DisplayName("批量审计的明细里绝不出现证件号原文")
    void bulkAuditDetailNeverCarriesTheValues() {
        loginAs(ADMIN_ID, true);
        when(userMapper.selectPage(any(), any())).thenReturn(threeRowPage());

        service.page(TENANT, unmaskedQuery());

        String json = JsonUtils.toJson(capturedEvent().getDetail());
        assertFalse(json.contains(ID_CARD), "身份证号原文进了哈希链");
        assertFalse(json.contains(BANK_CARD), "银行卡号原文进了哈希链");
        assertFalse(json.contains("1101"), "身份证号的前缀也不该出现：审计明细是长期留存、可批量读取的");
    }

    @Test
    @DisplayName("批量还原确实将原值返回调用方，否则上述断言针对的是未发生的操作")
    void theBulkRevealReallyReturnsRawValues() {
        loginAs(ADMIN_ID, true);
        when(userMapper.selectPage(any(), any())).thenReturn(threeRowPage());

        List<UserVO> records = service.page(TENANT, unmaskedQuery()).getRecords();

        assertEquals(ID_CARD, records.get(0).getAttributes().get("idCard"));
        assertEquals(BANK_CARD, records.get(1).getAttributes().get("bankCard"));
    }

    @Test
    @DisplayName("非管理员请求 unmasked=true：既拿不到原值，也不产生审计")
    void aNonAdminBulkRequestGetsMaskedValuesAndNoAudit() {
        loginAs(USER_ID, false);
        when(userMapper.selectPage(any(), any())).thenReturn(threeRowPage());

        List<UserVO> records = service.page(TENANT, unmaskedQuery()).getRecords();

        assertNotEquals(ID_CARD, records.get(0).getAttributes().get("idCard"),
                "普通员工拿到了身份证号原文");
        verify(auditService, never()).record(any());
    }

    @Test
    @DisplayName("默认列表查询（不带 unmasked）不揭开、不留痕")
    void theDefaultPageQueryNeitherRevealsNorAudits() {
        loginAs(ADMIN_ID, true);
        when(userMapper.selectPage(any(), any())).thenReturn(threeRowPage());

        List<UserVO> records = service.page(TENANT, new UserQuery()).getRecords();

        assertNotEquals(ID_CARD, records.get(0).getAttributes().get("idCard"));
        verify(auditService, never()).record(any());
    }

    @Test
    @DisplayName("一页里没有任何脱敏值时不写审计：批量揭开也不该每次翻页都刷一条")
    void bulkUnmaskedPageWithoutAnyMaskedValueIsNotAudited() {
        loginAs(ADMIN_ID, true);
        Page<UserEntity> page = new Page<>(1, 20);
        page.setRecords(List.of(rowWithOnlyPlainAttributes()));
        page.setTotal(1);
        when(userMapper.selectPage(any(), any())).thenReturn(page);

        service.page(TENANT, unmaskedQuery());

        verify(auditService, never()).record(any());
    }

    @Test
    @DisplayName("CSV 导出走的是同一条揭开路径，但必须把自己标成 csv_export 而不是 user_list")
    void anUnmaskedCsvExportLabelsItselfAsAnExport() {
        loginAs(ADMIN_ID, true);
        when(userMapper.selectPage(any(), any())).thenReturn(threeRowPage());

        service.exportCsv(TENANT, unmaskedQuery(), new ByteArrayOutputStream());

        // 导出会留下两条：page() 里那条批量揭开，加上 exportCsv 自己那条 user.export。
        // 两条都有意义，所以这里按事件类型挑，而不是断言「总共只有一条」。
        List<AuditEvent> events = capturedEvents();
        List<AuditEvent> bulk = events.stream()
                .filter(e -> BULK_EVENT_TYPE.equals(e.getEventType())).toList();
        assertEquals(1, bulk.size(),
                "一次只取一批的导出应当只留一条批量揭开记录：按行扇出会把哈希链灌满，"
                        + "而规模本来就在 detail 里");
        assertEquals("csv_export", bulk.get(0).getDetail().get("scope"),
                "将一次 CSV 导出记为「控制台列表查询」与事实不符：导出会生成可带走、"
                        + "可转发且离开系统后无法追回的文件，其风险与页面查看不同，"
                        + "事后调查必须能从链上区分这两类");
        assertEquals(500L, bulk.get(0).getDetail().get("pageSize"),
                "导出是按 500 行一批取数的，这个数应当照实反映批次大小");
        assertEquals(1, events.stream().filter(e -> "user.export".equals(e.getEventType())).count(),
                "导出本身那条审计不该被批量揭开那条挤掉");
    }

    // ============================== 桩 ==============================

    /**
     * 三行的一页，其中<b>只有两行</b>持有脱敏值：第一行身份证号与一条不脱敏的备注，
     * 第二行银行卡号，第三行只有该条不脱敏的备注。
     *
     * <p>刻意使行数与被还原的用户数不相等：{@code revealedUserCount} 若按
     * {@code page.getRecords().size()} 计算，该断言两边同为 3 也会通过，
     * 审计中的计数随之偏高，而计数偏高的规模比漏记更难发现。</p>
     */
    private static Page<UserEntity> threeRowPage() {
        Page<UserEntity> page = new Page<>(1, 20);
        page.setRecords(List.of(
                row(101L, Map.of("idCard", ID_CARD, "note", PLAIN)),
                row(102L, Map.of("bankCard", BANK_CARD)),
                rowWithOnlyPlainAttributes()));
        page.setTotal(3);
        return page;
    }

    private static UserEntity rowWithOnlyPlainAttributes() {
        return row(103L, Map.of("note", PLAIN));
    }

    private static UserEntity row(long id, Map<String, Object> attributes) {
        UserEntity user = new UserEntity();
        user.setId(id);
        user.setTenantId(TENANT);
        user.setUsername("user" + id);
        user.setStatus("ACTIVE");
        // exportCsv 直接拆箱这两个标志，留 null 会 NPE，与明文查看语义无关但会使用例在其它位置失败
        user.setEmailVerified(0);
        user.setMobileVerified(0);
        // primaryOrgId 留 null，理由同 base()：orgNameMap 因此不去碰 orgMapper
        user.setAttributes(JsonUtils.toJson(new LinkedHashMap<>(attributes)));
        return user;
    }

    private static UserQuery unmaskedQuery() {
        UserQuery query = new UserQuery();
        query.setUnmasked(true);
        query.setPageNum(1);
        query.setPageSize(20);
        return query;
    }

    /** 库里这个用户有三个扩展属性，其中两个的 schema 标了 masked=1。 */
    private static UserEntity stored() {
        UserEntity user = base();
        user.setAttributes(JsonUtils.toJson(new LinkedHashMap<>(Map.of(
                "idCard", ID_CARD,
                "bankCard", BANK_CARD,
                "note", PLAIN))));
        return user;
    }

    private static UserEntity storedWithoutMaskedValues() {
        UserEntity user = base();
        user.setAttributes(null);
        return user;
    }

    private static UserEntity storedWithBlankMaskedValues() {
        UserEntity user = base();
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put("idCard", null);
        attributes.put("bankCard", "");
        user.setAttributes(JsonUtils.toJson(attributes));
        return user;
    }

    private static UserEntity base() {
        UserEntity user = new UserEntity();
        user.setId(USER_ID);
        user.setTenantId(TENANT);
        user.setUsername(USERNAME);
        user.setStatus("ACTIVE");
        // primaryOrgId 刻意留 null：orgNameMap 因此不会调用 orgMapper，
        // 而组织名与本测试断言的明文查看语义无关
        return user;
    }

    /** idCard / bankCard / emptyCard / nullCard / oneChar / zero / flag / mail 标脱敏，note 不标。 */
    private static List<UserAttrSchemaEntity> schemas() {
        List<UserAttrSchemaEntity> schemas = new ArrayList<>();
        int sort = 0;
        for (String key : List.of("idCard", "bankCard", "emptyCard", "nullCard",
                "oneChar", "zero", "flag", "mail")) {
            schemas.add(schema(++sort, key, 1));
        }
        schemas.add(schema(++sort, "note", 0));
        return schemas;
    }

    private static UserAttrSchemaEntity schema(int sortNo, String fieldKey, int masked) {
        UserAttrSchemaEntity schema = new UserAttrSchemaEntity();
        schema.setTenantId(TENANT);
        schema.setFieldKey(fieldKey);
        schema.setFieldLabel(fieldKey);
        schema.setFieldType("STRING");
        schema.setMasked(masked);
        schema.setStatus("ACTIVE");
        schema.setSortNo(sortNo);
        return schema;
    }

    private static void loginAs(Long userId, boolean tenantAdmin) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(userId)
                .tenantId(TENANT)
                .username(userId.equals(USER_ID) ? USERNAME : "admin")
                .principalType("USER")
                .status("ACTIVE")
                .tenantAdmin(tenantAdmin)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of()));
    }

    private AuditEvent capturedEvent() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        return captor.getValue();
    }

    /** 一次动作合法地留下多条记录时用这个（导出：一条 user.export + 一条批量揭开）。 */
    private List<AuditEvent> capturedEvents() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService, atLeastOnce()).record(captor.capture());
        return captor.getAllValues();
    }
}
