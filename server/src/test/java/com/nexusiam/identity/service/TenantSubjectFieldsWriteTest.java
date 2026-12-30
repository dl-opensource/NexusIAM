package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.AbstractWrapper;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.web.TenantPortalUrls;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.identity.dto.TenantSaveRequest;
import com.nexusiam.identity.dto.TenantVO;
import com.nexusiam.identity.entity.TenantEntity;
import com.nexusiam.identity.mapper.TenantFederationMapper;
import com.nexusiam.identity.mapper.TenantMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.support.SubjectIdentity;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 租户主体身份三件套的写入语义（纯 Mockito，不起 Spring、不连库）。
 *
 * <p>固定四项各自会静默出错的事实：</p>
 * <ol>
 *   <li><b>新建时的两个缺省值。</b>{@code create} 必须在 {@code applyRequest} 之前写入
 *       {@code tenantType} 与 {@code credentialType}：该步骤的成对校验需要本行当前的类型，
 *       未预置时管理员只填号码会得到「非法的证件类型: null」，错误信息中的 null
 *       表示校验读取了尚未赋值的字段。</li>
 *   <li><b>号码存归一值。</b>库中保留两种写法（带空格与不带）时，{@code uk_tenant_credit} 无法识别
 *       同一主体已创建过租户。</li>
 *   <li><b>清空必须走显式 SET NULL。</b>全局 {@code update-strategy: not_null} 会将实体上的 null
 *       排除出 SET 子句，因此删除登记号码必须由 {@code clearTenantColumns} 补充该语句；
 *       号码清空时证件类型须一并置回 {@code NONE}，否则库中会留下 {@code USCC} 配空号码的行。</li>
 *   <li><b>唯一键冲突转为业务错误。</b>应用层查重无法阻止并发，数据库唯一键冲突后不应向管理员返回 500。</li>
 * </ol>
 */
class TenantSubjectFieldsWriteTest {

    private static final Long HOME = 1L;
    private static final Long TARGET = 42L;
    private static final String VALID_USCC = "91350100M000100Y43";
    /** 另一个算得过的号码：验「被别的租户占用」时要拿它与 VALID_USCC 区分，不能只用一个值。 */
    private static final String OTHER_USCC = "91350100M000100Y56";

    /** SET 子句里赋值项的形态：{@code social_credit_code=#{ew.paramNameValuePairs.MPGENVAL3}}。 */
    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private TenantMapper tenantMapper;
    private DataCryptoService crypto;
    private TenantService service;

    /**
     * {@code clearTenantColumns} 与 {@code page} 都在 wrapper 上按方法引用解析列名，
     * 而 mapper 是 mock 的，没人替 {@code TenantEntity} 建表元数据。
     */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, TenantEntity.class);
    }

    @BeforeEach
    void setUp() {
        tenantMapper = mock(TenantMapper.class);
        crypto = mock(DataCryptoService.class);
        // 密文桩：加解密都原样返回，这样断言能直接读业务值，而不是一串 mock 出来的 null
        when(crypto.encrypt(anyLong(), anyString())).thenAnswer(invocation -> invocation.getArgument(1));
        when(crypto.decrypt(anyString())).thenAnswer(invocation -> invocation.getArgument(0));
        service = new TenantService(tenantMapper, mock(TenantFederationMapper.class), mock(UserMapper.class),
                crypto, mock(AuditService.class), mock(IdentityEventPublisher.class),
                mock(TenantResolverImpl.class),
                new TenantPortalUrls(Optional.empty(), "http://localhost:8080"),
                mock(TenantQuotaService.class));
        when(tenantMapper.selectCount(any())).thenReturn(0L);

        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(HOME)
                .tenantCode("default")
                .username("root")
                .platformAdmin(true)
                .build());
        authenticate();
    }

    /** TenantContext 与 SecurityContextHolder 都是线程局部的，surefire 复用 JVM，漏清会污染后面的测试类。 */
    @AfterEach
    void tearDown() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    // ============================== 新建 ==============================

    @Test
    @DisplayName("新建不碰主体身份：落 ENTERPRISE + NONE，而不是把 null 交给成对校验")
    void createPresetsTheSubjectDefaults() {
        service.create(form("acme"));

        TenantEntity inserted = inserted();
        assertEquals(SubjectIdentity.TYPE_ENTERPRISE, inserted.getTenantType());
        assertEquals(SubjectIdentity.CREDENTIAL_NONE, inserted.getCredentialType());
        assertNull(inserted.getSocialCreditCode(), "没填号码就是没有，不能落一个空串占位");
    }

    @Test
    @DisplayName("新建只填号码不填类型：号码仍可通过校验，类型按缺省的 NONE 去配会直接拒绝")
    void createRejectsACodeWithoutACredentialType() {
        TenantSaveRequest request = form("acme");
        request.setSocialCreditCode(VALID_USCC);

        BizException ex = assertThrows(BizException.class, () -> service.create(request));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("不应填写号码"),
                () -> "NONE 配号码正是那行自相矛盾的数据，报错要说清是这一对不成立。实际：" + ex.getMessage());
        verify(tenantMapper, never()).insert(any(TenantEntity.class));
    }

    @Test
    @DisplayName("新建填了合法号码：类型归一成大写、号码去掉所有空白后一起落库")
    void createStoresTheNormalizedPair() {
        TenantSaveRequest request = form("acme");
        request.setTenantType(" enterprise ");
        request.setCredentialType("uscc");
        request.setSocialCreditCode("9135 0100 m000100Y43");

        service.create(request);

        TenantEntity inserted = inserted();
        assertEquals("ENTERPRISE", inserted.getTenantType());
        assertEquals("USCC", inserted.getCredentialType());
        assertEquals(VALID_USCC, inserted.getSocialCreditCode(),
                "库里不留两种写法，否则同一个主体带着空格与不带空格能各开一个租户");
    }

    @Test
    @DisplayName("新建号码校验位不对：400 且不落库，而非将资质归属到其他企业")
    void createRejectsABrokenCheckDigit() {
        TenantSaveRequest request = form("acme");
        request.setCredentialType("USCC");
        request.setSocialCreditCode("91350100M000100Y44");

        BizException ex = assertThrows(BizException.class, () -> service.create(request));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("校验位"), () -> "实际：" + ex.getMessage());
        verify(tenantMapper, never()).insert(any(TenantEntity.class));
    }

    @Test
    @DisplayName("新建时号码已被别的租户占用：CONFLICT，而不是等数据库唯一键报错变成 500")
    void createRejectsATakenCreditCode() {
        givenCreditCodeTaken(VALID_USCC);
        TenantSaveRequest request = form("acme");
        request.setCredentialType("USCC");
        request.setSocialCreditCode(VALID_USCC);

        BizException ex = assertThrows(BizException.class, () -> service.create(request));

        assertEquals(ErrorCode.CONFLICT.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains(VALID_USCC),
                () -> "要说清是哪个号码撞了，管理员才知道是别人占了还是自己抄错。实际：" + ex.getMessage());
        verify(tenantMapper, never()).insert(any(TenantEntity.class));
    }

    @Test
    @DisplayName("并发穿过应用层查重、撞上唯一键：翻成 CONFLICT，不是 500")
    void aDatabaseDuplicateKeyBecomesAConflict() {
        doThrowDuplicateKeyOnInsert();
        TenantSaveRequest request = form("acme");

        BizException ex = assertThrows(BizException.class, () -> service.create(request));

        assertEquals(ErrorCode.CONFLICT.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("已被占用"), () -> "实际：" + ex.getMessage());
    }

    // ============================== 编辑 ==============================

    @Test
    @DisplayName("编辑只改号码不带类型：沿用本行已存的证件类型，而不是把它清成空")
    void updateKeepsTheStoredCredentialTypeWhenOnlyTheCodeChanges() {
        givenRegistered(VALID_USCC);
        TenantSaveRequest request = form("新号码");
        request.setSocialCreditCode("91350100M000100Y43");

        service.update(TARGET, request);

        TenantEntity written = updated();
        assertEquals(SubjectIdentity.CREDENTIAL_USCC, written.getCredentialType(),
                "号码那一侧变了，类型那一侧必须跟着成立：把它清成 null 会让这一行再也解释不出号码");
        assertEquals(VALID_USCC, written.getSocialCreditCode());
    }

    @Test
    @DisplayName("编辑清空号码：号码真发出 SET NULL，且证件类型一并落回 NONE")
    void updateClearsTheCodeAndFallsBackToNone() {
        givenRegistered(VALID_USCC);
        TenantSaveRequest request = form("acme");
        request.setSocialCreditCode("");

        service.update(TARGET, request);

        assertEquals(SubjectIdentity.CREDENTIAL_NONE, updated().getCredentialType(),
                "留一行 USCC 配空号码，读的人分不清「还没登记」与「登记了没填」");
        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("social_credit_code"),
                "全局 not_null 策略会把实体上的 null 逐出 SET 子句：这一列必须走显式 SET NULL");
        assertNull(sets.get("social_credit_code"));
    }

    @Test
    @DisplayName("编辑时逐项清空可空列：每一列都必须实际发出 SET NULL")
    void updateClearsEveryBlankedNullableColumn() {
        TenantEntity existing = registered(VALID_USCC);
        existing.setContactName("张三");
        existing.setContactEmail("ops@example.com");
        existing.setContactPhone("010-88886666");
        when(tenantMapper.selectById(TARGET)).thenReturn(existing);

        // 控制台是整份表单提交：被删空的输入框交上来的是空串，不是缺键
        TenantSaveRequest request = form("acme");
        request.setDomain("");
        request.setLegalName("");
        request.setContactName("");
        request.setContactEmail("");
        request.setContactPhone("");
        request.setSocialCreditCode("");

        service.update(TARGET, request);

        Map<String, Object> sets = capturedSets();
        for (String column : List.of("domain", "legal_name", "contact_name",
                "contact_email", "contact_phone", "social_credit_code")) {
            assertTrue(sets.containsKey(column), "清空 " + column + " 没发出 SET，管理员删空保存后会还原");
            assertNull(sets.get(column), column + " 必须被写成 NULL");
        }
        assertTrue(sets.containsKey("updated_at"),
                "update(null, wrapper) 交不出实体，自动填充不触发，这一列必须手写");
        assertEquals("root", sets.get("updated_by"));
    }

    @Test
    @DisplayName("无字段需要清空时不执行多余 UPDATE：清空是额外语句，不应在正常路径上每次发出")
    void nothingToClearIssuesNoExtraStatement() {
        givenRegistered(VALID_USCC);
        TenantSaveRequest request = form("acme");
        request.setCredentialType(SubjectIdentity.CREDENTIAL_USCC);
        request.setSocialCreditCode(VALID_USCC);

        service.update(TARGET, request);

        verify(tenantMapper, never()).update(isNull(), any());
    }

    @Test
    @DisplayName("类型改为 NONE 但未清空号码：拒绝，成对校验依据合并后的行")
    void updateRejectsNoneWhileACodeIsStillOnTheRow() {
        givenRegistered(VALID_USCC);
        TenantSaveRequest request = form("acme");
        request.setCredentialType(SubjectIdentity.CREDENTIAL_NONE);

        BizException ex = assertThrows(BizException.class, () -> service.update(TARGET, request));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("不应填写号码"), () -> "实际：" + ex.getMessage());
        verify(tenantMapper, never()).updateById(any(TenantEntity.class));
    }

    @Test
    @DisplayName("改为已被其它租户占用的号码：CONFLICT 且不写库")
    void updateRejectsACodeTakenByAnotherTenant() {
        givenRegistered(VALID_USCC);
        givenCreditCodeTaken(OTHER_USCC);
        TenantSaveRequest request = form("acme");
        request.setSocialCreditCode(OTHER_USCC);

        BizException ex = assertThrows(BizException.class, () -> service.update(TARGET, request));

        assertEquals(ErrorCode.CONFLICT.getCode(), ex.getCode());
        verify(tenantMapper, never()).updateById(any(TenantEntity.class));
    }

    // ============================== 读取与筛选 ==============================

    @Test
    @DisplayName("联系人姓名与邮箱、电话一样是密文，出 VO 时必须解回来")
    void contactNameIsDecryptedOnTheWayOut() {
        TenantEntity existing = registered(VALID_USCC);
        existing.setContactName("cipher-contact-name");
        when(crypto.decrypt("cipher-contact-name")).thenReturn("张三");
        when(tenantMapper.selectById(TARGET)).thenReturn(existing);

        TenantVO vo = service.get(TARGET);

        assertEquals("张三", vo.getContactName(),
                "toVO 未调用解密时浏览器取得的是密文，表单上显示为不可读字符串");
        assertEquals(VALID_USCC, vo.getSocialCreditCode(), "登记号码是公开信息，不该走密文这条路");
        assertEquals("安客美信息技术有限公司", vo.getLegalName(), "登记全称同理：它的全部价值就在于能被精确比对");
        assertEquals(SubjectIdentity.CREDENTIAL_USCC, vo.getCredentialType());
    }

    @Test
    @DisplayName("类型筛选归一成大写再进条件；号码作为关键词时走精确匹配")
    void pageNormalizesTheTypeFilterAndMatchesTheCodeExactly() {
        PageQuery query = new PageQuery();
        query.setKeyword("9135 0100 M000100Y43");
        doReturn(new Page<TenantEntity>(1, 20))
                .when(tenantMapper).selectPage(any(), any());

        service.page(query, null, "enterprise");

        Collection<Object> params = capturedQueryParams();
        assertTrue(params.contains("ENTERPRISE"),
                () -> "类型条件没归一，管理员从别处传来小写值就会筛出一张空表。实际：" + params);
        assertTrue(params.contains(VALID_USCC),
                () -> "关键词是完整号码时要按归一值精确比对。实际：" + params);
    }

    // ============================== 桩与断言辅助 ==============================

    /** 库里已有一个登记了号码的租户：三件套齐、状态活跃。 */
    private TenantEntity registered(String creditCode) {
        TenantEntity entity = new TenantEntity();
        entity.setId(TARGET);
        entity.setCode("acme");
        entity.setName("Acme 客户");
        entity.setStatus("ACTIVE");
        entity.setTenantType(SubjectIdentity.TYPE_ENTERPRISE);
        entity.setCredentialType(SubjectIdentity.CREDENTIAL_USCC);
        entity.setSocialCreditCode(creditCode);
        entity.setLegalName("安客美信息技术有限公司");
        entity.setDomain("acme.nexusiam.local");
        return entity;
    }

    private void givenRegistered(String creditCode) {
        when(tenantMapper.selectById(TARGET)).thenReturn(registered(creditCode));
    }

    /**
     * 让「按号码查重」这一条 selectCount 返回 1，其余（编码、域名）仍返回 0。
     * 判据是条件里的实参值，而不是调用次序——次序会因为多写一行守卫而变，值不会。
     */
    private void givenCreditCodeTaken(String creditCode) {
        when(tenantMapper.selectCount(any())).thenAnswer(invocation -> {
            Wrapper<?> wrapper = invocation.getArgument(0);
            return paramsOf(wrapper).containsValue(creditCode) ? 1L : 0L;
        });
    }

    /**
     * 条件里的实参表。<b>先要一次 SQL 片段</b>：{@code addCondition} 把 {@code formatParam} 包在
     * {@code ISqlSegment} 里延迟展开，参数是在这一刻才落进表里的；不先取一次就会拿到一张空表。
     * 按值而不是按调用次序判定，才不会被一行新加的守卫打乱。
     */
    private static Map<String, Object> paramsOf(Wrapper<?> wrapper) {
        assertTrue(wrapper instanceof AbstractWrapper,
                "条件参数只在 AbstractWrapper 上，换包装类了就得一并改这里的取法");
        AbstractWrapper<?, ?, ?> conditions = (AbstractWrapper<?, ?, ?>) wrapper;
        conditions.getSqlSegment();
        return conditions.getParamNameValuePairs();
    }

    private void doThrowDuplicateKeyOnInsert() {
        doThrow(new DuplicateKeyException("Duplicate entry for key 'uk_tenant_credit'"))
                .when(tenantMapper).insert(any(TenantEntity.class));
    }

    private static TenantSaveRequest form(String name) {
        TenantSaveRequest request = new TenantSaveRequest();
        request.setCode("acme");
        request.setName(name);
        return request;
    }

    private TenantEntity inserted() {
        ArgumentCaptor<TenantEntity> captor = ArgumentCaptor.forClass(TenantEntity.class);
        verify(tenantMapper).insert(captor.capture());
        return captor.getValue();
    }

    private TenantEntity updated() {
        ArgumentCaptor<TenantEntity> captor = ArgumentCaptor.forClass(TenantEntity.class);
        verify(tenantMapper).updateById(captor.capture());
        return captor.getValue();
    }

    private Map<String, Object> capturedSets() {
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Wrapper<TenantEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(tenantMapper).update(isNull(), captor.capture());
        Wrapper<TenantEntity> wrapper = captor.getValue();
        assertTrue(wrapper instanceof LambdaUpdateWrapper,
                "清空必须走显式 SET 的 LambdaUpdateWrapper：实体更新在 not_null 策略下清不掉可空列");
        @SuppressWarnings("unchecked")
        LambdaUpdateWrapper<TenantEntity> update = (LambdaUpdateWrapper<TenantEntity>) wrapper;

        Map<String, Object> result = new LinkedHashMap<>();
        for (Matcher matcher = ASSIGNMENT.matcher(update.getSqlSet()); matcher.find(); ) {
            result.put(matcher.group(1), paramsOf(update).get(matcher.group(2)));
        }
        return result;
    }

    private Collection<Object> capturedQueryParams() {
        ArgumentCaptor<Wrapper<TenantEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(tenantMapper).selectPage(any(), captor.capture());
        return paramsOf(captor.getValue()).values();
    }

    private void authenticate() {
        UserPrincipal principal = UserPrincipal.builder()
                .id(9L)
                .tenantId(HOME)
                .tenantCode("default")
                .username("root")
                .status("ACTIVE")
                .platformAdmin(true)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(principal, null, principal.getAuthorities()));
    }
}
