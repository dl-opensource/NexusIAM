package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.spi.UserWritePort;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDate;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;

/**
 * 身份源同步的可空列写入语义（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p>同步侧的缺陷比控制台侧更隐蔽，其表现为<b>各项指标均正常</b>：源系统删除某用户的手机号后，
 * 同步记录 {@code user.sync_updated}、日志 {@code updated=1}、界面「最近同步时间」刷新，
 * 而 {@code nxi_user.mobile} 仍为旧号码。该号码继续接收找回口令与登录验证码，
 * 而接收方已不是该账号的所有者。</p>
 *
 * <p>根因是 {@code null} 在同步报文上语义歧义：「源侧该值为空」与「源侧未提供该字段」
 * 都表示为 {@code null}，而两者的正确处置相反。区分依据是 {@code governedFields}，
 * 它来自本轮命中的映射规则显式列出的目标字段：规则列出 {@code mobile} 时
 * 连接器才会查询源库该列，取回为空才可判定源侧已删除。</p>
 *
 * <p>因此本类固定三条边界：<b>没有映射规则就绝不清空</b>（与既有行为逐字节一致）、
 * <b>FIELD_MERGE 下未被合并的字段同样不得清空</b>（否则不合并的破坏性大于合并）、
 * <b>整轮全空也要清空</b>（清空必须置于 {@code touched} 判断之外）。</p>
 */
class UserServiceSyncClearTest {

    private static final Long TENANT = 7L;
    private static final Long USER_ID = 31L;
    private static final Long SOURCE_ID = 5L;
    private static final String OPERATOR = "sync:corp-hr";

    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private UserMapper userMapper;
    private UserService service;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
    }

    @BeforeEach
    void setUp() {
        userMapper = mock(UserMapper.class);
        service = new UserService(userMapper, mock(UserOrgMapper.class), mock(OrgMapper.class),
                mock(GroupMemberMapper.class), mock(OrgService.class), mock(UserAttributeService.class),
                mock(PasswordService.class), mock(PasswordPolicyService.class), mock(TenantService.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class),
                new TransactionTemplate(mock(PlatformTransactionManager.class)),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));
        when(userMapper.selectOne(any())).thenReturn(stored());
    }

    @Test
    @DisplayName("源侧手机号变空且映射规则列出 mobile：必须实际发出 SET mobile = NULL")
    void sourceWinsClearsAGovernedColumnWhoseSourceValueWentEmpty() {
        service.upsertFromSource(request().governedFields(Set.of("mobile")).mobile(null).build());

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("mobile"),
                "映射规则点了 mobile、源里取回来是空的，这一列必须清掉；"
                        + "留着它，找回口令与登录验证码会继续发到一个已经不属于本人的号码上");
        assertNull(sets.get("mobile"));
        assertEquals(OPERATOR, sets.get("updated_by"),
                "同步跑在定时任务线程里没有安全上下文，操作人只能来自 request.operator");
    }

    @Test
    @DisplayName("未配置映射规则时绝不清空：与既有行为逐字节一致")
    void syncWithoutMappingRulesNeverClears() {
        service.upsertFromSource(request().governedFields(null).mobile(null).nickname("新昵称").build());

        verify(userMapper, never()).update(any(), any());
        ArgumentCaptor<UserEntity> entity = ArgumentCaptor.forClass(UserEntity.class);
        verify(userMapper).updateById(entity.capture());
        assertEquals("新昵称", entity.getValue().getNickname(), "有值的字段仍写入，这一档未破坏正常路径");
    }

    @Test
    @DisplayName("上游 IdP 的 JIT 刷新传空集合：一次断言里少了 claim 不足以断定用户没有那个值")
    void emptyGovernedFieldsMeansNoClearing() {
        service.upsertFromSource(request().governedFields(Set.of()).mobile(null).email(null).build());

        verify(userMapper, never()).update(any(), any());
    }

    @Test
    @DisplayName("FIELD_MERGE 下没被合并的字段不许清：不合并却清空，比合并更破坏")
    void fieldMergeOnlyClearsWhatItAlsoMerges() {
        service.upsertFromSource(request()
                .conflictStrategy("FIELD_MERGE")
                .mergeFields(List.of("email"))
                .governedFields(Set.of("email", "mobile", "nickname"))
                .email(null).mobile(null).nickname(null)
                .build());

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("email"), "勾选合并的字段，源侧为空即应清空");
        assertFalse(sets.containsKey("mobile"),
                "mobile 不在 mergeFields 中，本轮未合并该字段，不得清除库中的值");
        assertFalse(sets.containsKey("nickname"), "同上");
    }

    @Test
    @DisplayName("整轮源值全空、一个字段都没赋值时也必须清：清空排在 touched 判断之外")
    void anAllEmptySourceRoundStillClears() {
        service.upsertFromSource(request()
                .governedFields(Set.of("email", "mobile"))
                .idSourceId(null).externalId(null)
                .email(null).mobile(null)
                .build());

        verify(userMapper, never()).updateById(any(UserEntity.class));
        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("email") && sets.containsKey("mobile"),
                "这一轮 touched 恒为 false，而该轮次正是最需要清空的；"
                        + "把清空写在 if (touched) 里面就会整轮静默跳过");
    }

    @Test
    @DisplayName("UserUpsertRequest 不携带的列（gender/birthDate/timezone/leaveDate/remark）永不被同步清掉")
    void columnsTheUpsertRequestDoesNotCarryAreNeverCleared() {
        service.upsertFromSource(request()
                .governedFields(Set.of("gender", "remark", "birthDate", "timezone", "leaveDate", "mobile"))
                .mobile(null)
                .build());

        Map<String, Object> sets = capturedSets();
        for (String column : List.of("gender", "remark", "birth_date", "timezone", "leave_date")) {
            assertFalse(sets.containsKey(column),
                    column + " 不是同步的映射目标，报文中没有该项；"
                            + "缺键必须按源侧未提供处理，否则一次同步会清除管理员手工维护的离职日期");
        }
        assertTrue(sets.containsKey("mobile"), "同一条语句中 mobile 仍须清空，两项判定不得合并为一个开关");
    }

    @Test
    @DisplayName("映射到 avatar 的值终于写进 nxi_user.avatar，而不再只落进绑定表")
    void mappedAvatarReachesTheUserColumn() {
        service.upsertFromSource(request()
                .governedFields(Set.of("avatar"))
                .avatar("https://cdn.example.com/a.png")
                .build());

        ArgumentCaptor<UserEntity> entity = ArgumentCaptor.forClass(UserEntity.class);
        verify(userMapper).updateById(entity.capture());
        assertEquals("https://cdn.example.com/a.png", entity.getValue().getAvatar(),
                "avatar 一直是 FieldMapper.SUPPORTED_TARGETS 中的合法目标，映射也确实生效，"
                        + "但 UserUpsertRequest 缺少该字段时值在写入口中断");
        verify(userMapper, never()).update(any(), any());
    }

    @Test
    @DisplayName("源里头像被删掉：avatar 同样要清，不能留一张已经不属于这个人的脸")
    void emptiedAvatarIsCleared() {
        service.upsertFromSource(request().governedFields(Set.of("avatar")).avatar(null).build());

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("avatar"));
        assertNull(sets.get("avatar"));
    }

    @Test
    @DisplayName("WHERE 必须同时带 id 与 tenant_id，且 SET 里不许出现租户列")
    void clearIsScopedToTenant() {
        service.upsertFromSource(request().governedFields(Set.of("mobile")).mobile(null).build());

        LambdaUpdateWrapper<UserEntity> wrapper = capturedWrapper();
        Map<String, Object> where = assignments(wrapper.getSqlSegment(), wrapper.getParamNameValuePairs());
        assertEquals(USER_ID, where.get("id"));
        assertEquals(TENANT, where.get("tenant_id"), "本工程没有租户拦截器，这一条必须手写");
        assertFalse(capturedSets().containsKey("tenant_id"));
    }

    // ============================== 桩与断言辅助 ==============================

    /** 同步进来的用户：库中各列均有值，使清空操作存在可清空的目标。 */
    private static UserEntity stored() {
        UserEntity user = new UserEntity();
        user.setId(USER_ID);
        user.setTenantId(TENANT);
        user.setUsername("zhangsan");
        user.setEmail("zhangsan@example.com");
        user.setMobile("13800000000");
        user.setNickname("三哥");
        user.setAvatar("/assets/old.png");
        user.setGender("MALE");
        user.setHireDate(LocalDate.of(2020, 3, 4));
        user.setRemark("手工维护的备注");
        user.setStatus("ACTIVE");
        return user;
    }

    /**
     * 一份「命中了已有用户、SOURCE_WINS、映射规则点过名」的同步请求骨架。
     *
     * <p>字段值一律留空由用例自己填：本测试考的是清空语义，不是赋值语义。</p>
     */
    private static UserWritePort.UserUpsertRequest.UserUpsertRequestBuilder request() {
        return UserWritePort.UserUpsertRequest.builder()
                .tenantId(TENANT)
                .existingUserId(USER_ID)
                .idSourceId(SOURCE_ID)
                .externalId("e-1")
                .operator(OPERATOR);
    }

    private Map<String, Object> capturedSets() {
        LambdaUpdateWrapper<UserEntity> wrapper = capturedWrapper();
        return assignments(wrapper.getSqlSet(), wrapper.getParamNameValuePairs());
    }

    private LambdaUpdateWrapper<UserEntity> capturedWrapper() {
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Wrapper<UserEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(userMapper).update(isNull(), captor.capture());
        Wrapper<UserEntity> wrapper = captor.getValue();
        assertTrue(wrapper instanceof LambdaUpdateWrapper,
                "清空必须走显式 SET 的 LambdaUpdateWrapper：实体更新在 not_null 策略下清不掉可空列");
        @SuppressWarnings("unchecked")
        LambdaUpdateWrapper<UserEntity> update = (LambdaUpdateWrapper<UserEntity>) wrapper;
        return update;
    }

    private static Map<String, Object> assignments(String clause, Map<String, Object> params) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (Matcher matcher = ASSIGNMENT.matcher(clause == null ? "" : clause); matcher.find(); ) {
            result.put(matcher.group(1), params.get(matcher.group(2)));
        }
        return result;
    }
}
