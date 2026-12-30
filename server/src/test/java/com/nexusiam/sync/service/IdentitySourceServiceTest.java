package com.nexusiam.sync.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.meta.IamFieldCatalog;
import com.nexusiam.sync.connector.ConnectorRegistry;
import com.nexusiam.sync.dto.IdentitySourceSaveRequest;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.SyncJobMapper;
import com.nexusiam.sync.mapper.SyncScheduledJobMapper;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.mapping.FieldMapper;
import com.nexusiam.sync.scheduler.SyncScheduler;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 身份源 {@code target_org_id} 这一个列的两件事：写得进去、以及存下来之前先核对
 * （纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p><b>写入语义。</b>{@code cron_expression} 与 {@code target_org_id} 两个可空列刻意不走
 * {@code updateById} 的实体：MyBatis-Plus 全局的 NOT_NULL 更新策略会整体忽略 null 字段，
 * 而「取消定时同步」和「解绑落地组织」都必须能把列写成 NULL。若 {@code UpdateWrapper} 里
 * 写死 {@code .set(..., null)}，管理员在编辑弹窗里填的落地组织 ID 与新 cron 都无法落库：
 * 保存不报错、界面回显空值、审计明细里却记着他以为存进去的那个 cron。
 * 这里把「设置」「改值」「清空」「不变」四种动作全部固定。</p>
 *
 * <p><b>保存期闸门。</b>落地组织必须校验：不存在的、或属于别的租户的组织 ID 都应拒绝保存。
 * 后果不在保存那一刻，而在下一轮同步——{@code SyncEngine.applyUser} 把它当 {@code primaryOrgId}
 * 传下去，{@code UserService} 对新建与已存在的用户都会 {@code requireOrg}，源用户没有可解析部门时
 * 就逐个失败，原因只落在同步明细里，身份源列表上看不出任何异常。</p>
 *
 * <p>断言读的是 {@code UpdateWrapper} 的 SET 子句而不是生成的 SQL 文本：本测试要表达的是
 * 「哪一列被写成了什么值」，SQL 的排版不应导致失败。</p>
 */
class IdentitySourceServiceTest {

    private static final Long TENANT = 7L;
    private static final Long SOURCE_ID = 42L;
    private static final Long ORG_ID = 900L;
    private static final Long OTHER_ORG_ID = 901L;
    /** 库里没有、或者属于别的租户的组织：{@code OrgService.requireOrg} 会抛 ORG_NOT_FOUND。 */
    private static final Long UNKNOWN_ORG_ID = 900900L;
    private static final Long APP_ID = 300L;
    /** 库里没有、或者属于别的租户的应用：{@code checkTargetApp} 查不到行就抛 APP_NOT_FOUND。 */
    private static final Long UNKNOWN_APP_ID = 300300L;
    private static final String CRON = "0 0 2 * * ?";
    private static final String OTHER_CRON = "0 30 3 * * ?";

    /** {@code getSqlSet()} 的形态：{@code target_org_id=#{ew.paramNameValuePairs.MPGENVAL1}}。 */
    private static final Pattern SET_CLAUSE =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private IdSourceMapper idSourceMapper;
    private OrgService orgService;
    private AppMapper appMapper;
    private SourceConfigSecrets secrets;
    private IdentitySourceService service;

    /** LambdaUpdateWrapper.set() 与 getTargetSql() 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, IdSourceEntity.class);
        TableInfoHelper.initTableInfo(assistant, AppEntity.class);
    }

    @BeforeEach
    void setUp() {
        idSourceMapper = mock(IdSourceMapper.class);
        orgService = mock(OrgService.class);
        appMapper = mock(AppMapper.class);
        secrets = mock(SourceConfigSecrets.class);
        service = new IdentitySourceService(idSourceMapper, mock(SyncJobMapper.class),
                mock(SyncScheduledJobMapper.class), mock(UserLinkMapper.class), orgService, appMapper,
                mock(SourceConfigValidator.class), secrets, mock(ConnectorRegistry.class),
                mock(SyncScheduler.class), mock(AuditService.class), mock(IdentityEventPublisher.class),
                mock(IamFieldCatalog.class), mock(FieldMapper.class));
        // 凭据合并与加密都不是本测试的对象：原样透传，让 config 走完整条写入链路即可
        when(secrets.mergeSecrets(any(), any())).thenAnswer(call -> call.getArgument(0));
        when(secrets.encryptTree(eq(TENANT), any())).thenAnswer(call -> call.getArgument(1));
        when(secrets.isUnchangedSecret(any())).thenReturn(true);
        when(idSourceMapper.selectCount(any())).thenReturn(0L);
    }

    @Test
    @DisplayName("编辑时填写落地组织 ID：值必须写进库，且只由 UpdateWrapper 这一个通道写")
    void updatePersistsNewlySetTargetOrgId() {
        givenStored(existing(null, null));

        service.update(TENANT, SOURCE_ID, request(ORG_ID, null));

        assertEquals(ORG_ID, capturedSets().get("target_org_id"),
                "落地组织 ID 必须落库，否则同步进来的用户没有落地组织");
        // 两处都写会让「清空」永远失效：NOT_NULL 策略下实体上的 null 会被整体忽略
        assertNull(capturedEntity().getTargetOrgId(), "落地组织只应由 UpdateWrapper 写入");
    }

    @Test
    @DisplayName("编辑时把落地组织换成另一个：新值覆盖旧值")
    void updatePersistsChangedTargetOrgId() {
        givenStored(existing(ORG_ID, null));

        service.update(TENANT, SOURCE_ID, request(OTHER_ORG_ID, null));

        assertEquals(OTHER_ORG_ID, capturedSets().get("target_org_id"));
    }

    @Test
    @DisplayName("编辑时清空落地组织：必须显式 SET NULL，不能靠忽略 null 字段")
    void updateClearsTargetOrgId() {
        givenStored(existing(ORG_ID, null));

        service.update(TENANT, SOURCE_ID, request(null, null));

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("target_org_id"), "解绑落地组织必须真的发出一条 SET NULL");
        assertNull(sets.get("target_org_id"));
    }

    @Test
    @DisplayName("编辑时填写 cron：值必须写进库，否则定时同步永远不会被武装")
    void updatePersistsNewlySetCron() {
        givenStored(existing(null, null));

        service.update(TENANT, SOURCE_ID, request(null, CRON));

        assertEquals(CRON, capturedSets().get("cron_expression"));
        assertNull(capturedEntity().getCronExpression(), "cron 只应由 UpdateWrapper 写入");
    }

    @Test
    @DisplayName("编辑时取消定时同步：cron 必须被清成 NULL")
    void updateClearsCron() {
        givenStored(existing(null, CRON));

        service.update(TENANT, SOURCE_ID, request(null, null));

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("cron_expression"), "取消定时同步必须真的发出一条 SET NULL");
        assertNull(sets.get("cron_expression"));
    }

    @Test
    @DisplayName("三列都没变：不多发一条 UPDATE，常态编辑只有一次数据库往返")
    void updateSkipsSecondStatementWhenAllNullableColumnsUnchanged() {
        givenStored(existing(ORG_ID, CRON));

        service.update(TENANT, SOURCE_ID, request(ORG_ID, CRON));

        verify(idSourceMapper, never()).update(any(), any());
        verify(idSourceMapper).updateById(any(IdSourceEntity.class));
    }

    // ============================== 保存期闸门：落地组织必须存在且属于本租户 ==============================

    @Test
    @DisplayName("编辑时填了不存在或别的租户的落地组织：拒绝，且两条 UPDATE 都不许发出去")
    void updateRejectsTargetOrgOutsideTenant() {
        givenStored(existing(null, null));
        givenUnknownOrg(UNKNOWN_ORG_ID);

        BizException e = assertThrows(BizException.class,
                () -> service.update(TENANT, SOURCE_ID, request(UNKNOWN_ORG_ID, null)));

        assertEquals(ErrorCode.ORG_NOT_FOUND, e.getErrorCode());
        verify(idSourceMapper, never()).updateById(any(IdSourceEntity.class));
        verify(idSourceMapper, never()).update(any(), any());
    }

    @Test
    @DisplayName("新建时填了不存在或别的租户的落地组织：拒绝，一行都不许写库")
    void createRejectsTargetOrgOutsideTenant() {
        givenUnknownOrg(UNKNOWN_ORG_ID);
        IdentitySourceSaveRequest request = new IdentitySourceSaveRequest();
        request.setCode("corp-ldap");
        request.setName("公司 LDAP");
        request.setConfig(Map.of("baseUrl", "ldap://127.0.0.1:389"));
        request.setTargetOrgId(UNKNOWN_ORG_ID);

        BizException e = assertThrows(BizException.class, () -> service.create(TENANT, request));

        assertEquals(ErrorCode.ORG_NOT_FOUND, e.getErrorCode());
        verify(idSourceMapper, never()).insert(any(IdSourceEntity.class));
    }

    @Test
    @DisplayName("落地组织非空时必须按本租户口径核对一次，否则校验等于没有")
    void updateChecksTargetOrgAgainstOwnTenant() {
        givenStored(existing(null, null));

        service.update(TENANT, SOURCE_ID, request(ORG_ID, null));

        verify(orgService).requireOrg(TENANT, ORG_ID);
    }

    @Test
    @DisplayName("解绑落地组织（留空）为合法状态：不查询组织，仍执行 SET NULL")
    void updateWithoutTargetOrgSkipsOrgCheck() {
        givenStored(existing(ORG_ID, CRON));

        service.update(TENANT, SOURCE_ID, request(null, CRON));

        verify(orgService, never()).requireOrg(any(), any());
        assertTrue(capturedSets().containsKey("target_org_id"));
    }

    // ============================== 保存期闸门：落地应用必须存在且属于本租户 ==============================

    @Test
    @DisplayName("编辑时填写落地应用 ID：值必须写进库，且只由 UpdateWrapper 这一个通道写")
    void updatePersistsNewlySetTargetAppId() {
        givenStored(existing(null, null));
        givenKnownApp();

        service.update(TENANT, SOURCE_ID, request(null, null, APP_ID));

        assertEquals(APP_ID, capturedSets().get("target_app_id"),
                "落地应用 ID 必须落库，否则同步进来的角色与权限点落不进那个应用的命名空间");
        // 两处都写会让「清空」永远失效：NOT_NULL 策略下实体上的 null 会被整体忽略
        assertNull(capturedEntity().getTargetAppId(), "落地应用只应由 UpdateWrapper 写入");
    }

    @Test
    @DisplayName("编辑时清空落地应用：必须显式 SET NULL，把角色/权限点收回平台档")
    void updateClearsTargetAppId() {
        givenStored(existing(null, null, APP_ID));

        service.update(TENANT, SOURCE_ID, request(null, null, null));

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("target_app_id"), "解绑落地应用必须真的发出一条 SET NULL");
        assertNull(sets.get("target_app_id"));
        verify(appMapper, never()).selectOne(any());
    }

    @Test
    @DisplayName("显式填 0（平台档）折成 NULL 落库：同一个含义在库里只留一种写法")
    void updateNormalizesExplicitPlatformAppIdToNull() {
        givenStored(existing(null, null, APP_ID));

        service.update(TENANT, SOURCE_ID, request(null, null, 0L));

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("target_app_id"));
        assertNull(sets.get("target_app_id"), "0 与留空是同一个意思，不能存成两种值");
        verify(appMapper, never()).selectOne(any());
    }

    @Test
    @DisplayName("编辑时填了不存在或别的租户的落地应用：拒绝，且两条 UPDATE 都不许发出去")
    void updateRejectsTargetAppOutsideTenant() {
        givenStored(existing(null, null));

        BizException e = assertThrows(BizException.class,
                () -> service.update(TENANT, SOURCE_ID, request(null, null, UNKNOWN_APP_ID)));

        assertEquals(ErrorCode.APP_NOT_FOUND, e.getErrorCode());
        verify(idSourceMapper, never()).updateById(any(IdSourceEntity.class));
        verify(idSourceMapper, never()).update(any(), any());
    }

    @Test
    @DisplayName("新建时填了不存在或别的租户的落地应用：拒绝，一行都不许写库")
    void createRejectsTargetAppOutsideTenant() {
        IdentitySourceSaveRequest request = new IdentitySourceSaveRequest();
        request.setCode("corp-db");
        request.setName("公司数据库");
        request.setConfig(Map.of("url", "jdbc:mysql://127.0.0.1:3306/hr",
                "userQuery", "SELECT id, username FROM users"));
        request.setTargetAppId(UNKNOWN_APP_ID);

        BizException e = assertThrows(BizException.class, () -> service.create(TENANT, request));

        assertEquals(ErrorCode.APP_NOT_FOUND, e.getErrorCode());
        verify(idSourceMapper, never()).insert(any(IdSourceEntity.class));
    }

    @Test
    @DisplayName("落地应用的查询必须同时限定 id 与本租户，否则跨租户的应用 ID 也能通过校验")
    void updateChecksTargetAppAgainstOwnTenant() {
        givenStored(existing(null, null));
        givenKnownApp();

        service.update(TENANT, SOURCE_ID, request(null, null, APP_ID));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Wrapper<AppEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(appMapper).selectOne(captor.capture());
        String sql = captor.getValue().getTargetSql();
        // "tenant_id =" 本身就含 "id =" 这个子串，直接断言等于没断言：先把它摘掉再看主键条件在不在
        assertTrue(sql.replace("tenant_id =", "").contains("id ="), "必须按应用主键查: " + sql);
        assertTrue(sql.contains("tenant_id ="), "少了租户条件，别的租户的应用 ID 就能被填进来: " + sql);
    }

    // ============================== 桩与断言辅助 ==============================

    /** {@code OrgService.requireOrg} 查不到组织（或组织属于别的租户）时的行为。 */
    private void givenUnknownOrg(Long orgId) {
        doThrow(new BizException(ErrorCode.ORG_NOT_FOUND, "组织不存在: " + orgId))
                .when(orgService).requireOrg(TENANT, orgId);
    }

    /** 应用存在且属于本租户。{@code appMapper} 未被桩定时默认返回 null，正好是「查不到」那一档。 */
    private void givenKnownApp() {
        when(appMapper.selectOne(any())).thenReturn(new AppEntity());
    }

    private void givenStored(IdSourceEntity stored) {
        // update() 会读两次：入口的 requireOwned 与写完后重新加载的那份
        when(idSourceMapper.selectOne(any())).thenReturn(stored);
    }

    /** 库里现存的身份源；只有本测试关心的两列随用例变化，其余取一组不需要连接器能力的保守值。 */
    private static IdSourceEntity existing(Long targetOrgId, String cron) {
        return existing(targetOrgId, cron, null);
    }

    private static IdSourceEntity existing(Long targetOrgId, String cron, Long targetAppId) {
        return IdSourceEntity.builder()
                .id(SOURCE_ID)
                .tenantId(TENANT)
                .code("corp-ldap")
                .name("公司 LDAP")
                .type("LDAP")
                .direction("INBOUND")
                .config("{}")
                .syncMode("FULL")
                .conflictStrategy("SOURCE_WINS")
                .cronExpression(cron)
                .targetOrgId(targetOrgId)
                .targetAppId(targetAppId)
                .autoCreateUser(1)
                .autoDisableUser(1)
                .autoDeleteUser(0)
                .reversePushEnabled(0)
                .status("ACTIVE")
                .build();
    }

    /**
     * 一份只改这两列的保存请求。
     *
     * <p>{@code code / name / type / direction / syncMode} 一律留空走 {@code existing} 的回退分支：
     * 一来这不是本测试的对象，二来 type 与 syncMode 一旦改动就会去问连接器能力，
     * 把 {@code ConnectorRegistry} 也拖进桩里。</p>
     */
    private static IdentitySourceSaveRequest request(Long targetOrgId, String cron) {
        return request(targetOrgId, cron, null);
    }

    private static IdentitySourceSaveRequest request(Long targetOrgId, String cron, Long targetAppId) {
        IdentitySourceSaveRequest request = new IdentitySourceSaveRequest();
        request.setConfig(Map.of("baseUrl", "ldap://127.0.0.1:389"));
        request.setTargetOrgId(targetOrgId);
        request.setCronExpression(cron);
        request.setTargetAppId(targetAppId);
        return request;
    }

    private IdSourceEntity capturedEntity() {
        ArgumentCaptor<IdSourceEntity> captor = ArgumentCaptor.forClass(IdSourceEntity.class);
        verify(idSourceMapper).updateById(captor.capture());
        return captor.getValue();
    }

    /** 第二条语句（可空列专用）的 SET 子句，还原成「列名 → 实参」。 */
    private Map<String, Object> capturedSets() {
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Wrapper<IdSourceEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(idSourceMapper).update(any(), captor.capture());
        Wrapper<IdSourceEntity> wrapper = captor.getValue();
        Map<String, Object> result = new LinkedHashMap<>();
        if (wrapper instanceof LambdaUpdateWrapper<IdSourceEntity> update) {
            String sqlSet = update.getSqlSet();
            Map<String, Object> params = update.getParamNameValuePairs();
            for (Matcher matcher = SET_CLAUSE.matcher(sqlSet == null ? "" : sqlSet); matcher.find(); ) {
                result.put(matcher.group(1), params.get(matcher.group(2)));
            }
        }
        return result;
    }
}
