package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.dto.UserUpdateRequest;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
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
import static org.junit.jupiter.api.Assertions.assertNotNull;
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
 * 控制台「编辑用户」与 CSV 导入的可空列写入语义（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p>{@code nxi_user} 上有 14 个可空列，而全局 {@code update-strategy: not_null}
 * 会让 {@code updateById} 整体跳过实体上为 null 的字段。于是管理员在编辑弹窗里删掉手机号、
 * 保存返回 200、审计照记 {@code user.updated}、刷新回来号码还原样在那儿。
 * 这不只是难看：那个号码会继续收到找回口令与登录验证码，而它已经不属于这个人了。</p>
 *
 * <p>清空因此必须另走一条显式 {@code SET ... = NULL} 的 {@code update(null, wrapper)}。
 * 但可清空的列必须按调用方区分，因为同一个 {@code update} 有两个意图相反的调用方：
 * 控制台表单渲染出的每一列都是权威来源（留空 = 清除），
 * CSV 导入中<b>表头不存在</b>的列必须原样保留（否则一份只带 username/email 的表格
 * 会一次清空所有用户的备注、职位与入职日期）。</p>
 *
 * <p>断言读取 {@code LambdaUpdateWrapper} 的 SET 子句（还原为「列名 → 实参」）而非 SQL 文本，
 * 写法与 {@code UpstreamIdpNullableColumnUpdateTest} 一致。</p>
 */
class UserServiceNullableColumnClearTest {

    private static final Long TENANT = 7L;
    private static final Long USER_ID = 31L;

    /** SET 与 WHERE 子句里赋值项的形态：{@code email=#{ew.paramNameValuePairs.MPGENVAL3}}。 */
    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private UserMapper userMapper;
    private UserService service;

    /** LambdaUpdateWrapper 的 set()/eq() 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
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
        when(userMapper.selectCount(any())).thenReturn(0L);
    }

    // ============================== 控制台编辑 ==============================

    @Test
    @DisplayName("编辑时清空的可空列必须实际发出 SET NULL，而不是被 not_null 策略静默丢弃")
    void consoleEditClearsEveryBlankedColumn() {
        UserUpdateRequest request = new UserUpdateRequest();
        // antd 输入框清空后提交空串而非 null，两种形态都必须视为清空
        request.setEmail("");
        request.setNickname("   ");
        request.setRemark(null);
        request.setHireDate(null);
        request.setDisplayName("张三");

        service.update(TENANT, USER_ID, request);

        Map<String, Object> sets = capturedSets();
        for (String column : List.of("email", "nickname", "remark", "hire_date")) {
            assertTrue(sets.containsKey(column),
                    "清空 " + column + " 必须实际发出一条 SET，缺少该列表示退回实体更新");
            assertNull(sets.get(column), column + " 必须被写成 NULL");
        }
        // 有值的列走实体更新，不应出现在只负责清空的 wrapper 中
        assertFalse(sets.containsKey("display_name"), "有值的列被 wrapper 一并清空");
        ArgumentCaptor<UserEntity> entity = ArgumentCaptor.forClass(UserEntity.class);
        verify(userMapper).updateById(entity.capture());
        assertEquals("张三", entity.getValue().getDisplayName(), "填了值的列仍写值，清空逻辑未破坏正常路径");
    }

    @Test
    @DisplayName("实体上这些列都是 null——证明单靠 updateById 永远清不掉，那条 wrapper 不是多余的")
    void entityUpdateAloneCannotExpressAClear() {
        UserUpdateRequest request = new UserUpdateRequest();
        request.setEmail("");

        service.update(TENANT, USER_ID, request);

        ArgumentCaptor<UserEntity> captor = ArgumentCaptor.forClass(UserEntity.class);
        verify(userMapper).updateById(captor.capture());
        assertNull(captor.getValue().getEmail(),
                "实体上 email 是 null，而全局是 not_null 更新策略：这一列根本不会进 SET 子句");
        verify(userMapper).update(isNull(), any());
    }

    @Test
    @DisplayName("控制台表单不渲染头像，因此 avatar 不得被编辑操作清空")
    void consoleEditNeverClearsAvatarBecauseTheFormDoesNotRenderIt() {
        assertFalse(UserService.FORM_CLEARABLE_FIELDS.contains("avatar"),
                "UsersPage.tsx 的编辑表单没有头像输入，提交的 avatar 恒为 null；"
                        + "将其视为权威留空后，管理员每次修改备注都会清除用户在个人设置中上传的头像。"
                        + "用户列表虽有只读头像栏，可见的清除结果属于管理员修改备注删除他人头像，"
                        + "其排查难度高于不可见");

        service.update(TENANT, USER_ID, new UserUpdateRequest());

        assertFalse(capturedSets().containsKey("avatar"), "avatar 被误清了");
    }

    @Test
    @DisplayName("调用方只授权清 email 时，同样为空的 mobile 必须原样保留")
    void onlyTheGrantedFieldsAreCleared() {
        UserUpdateRequest request = new UserUpdateRequest();
        request.setEmail("");
        request.setMobile("");

        service.update(TENANT, USER_ID, request, Set.of("email"));

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("email"), "被授权的列要清");
        assertFalse(sets.containsKey("mobile"),
                "没被授权的列不能清：CSV 导入正是靠这一档保住「表头里没有的列」");
    }

    @Test
    @DisplayName("NOT NULL 列与另有归属的列绝不能跟着可空列一起被清掉")
    void neverClearsColumnsThatMustNotBeNull() {
        UserUpdateRequest request = new UserUpdateRequest();
        request.setLocale(null);
        request.setUserType(null);
        request.setMobileCountryCode(null);
        request.setPrimaryOrgId(null);

        service.update(TENANT, USER_ID, request);

        Map<String, Object> sets = capturedSets();
        for (String column : List.of("locale", "user_type", "mobile_country_code", "status",
                "primary_org_id", "attributes", "username")) {
            assertFalse(sets.containsKey(column),
                    column + " 不该出现在 SET NULL 里：前三者 DDL 上是 NOT NULL DEFAULT，"
                            + "写 NULL 直接报错；primary_org_id 由 bindOrgs 统一处置，"
                            + "在此重复维护会与 nxi_user_org.primary_flag 冲突");
        }
    }

    @Test
    @DisplayName("没有列需要清空时不额外发一条 UPDATE")
    void nothingToClearIssuesNoExtraStatement() {
        UserUpdateRequest request = fullyPopulated();

        service.update(TENANT, USER_ID, request);

        verify(userMapper, never()).update(any(), any());
    }

    @Test
    @DisplayName("WHERE 必须同时带 id 与 tenant_id，且 SET 里不许出现租户列")
    void clearIsScopedToTenantAndNeverRewritesTenantColumn() {
        UserUpdateRequest request = new UserUpdateRequest();
        request.setEmail("");

        service.update(TENANT, USER_ID, request);

        LambdaUpdateWrapper<UserEntity> wrapper = capturedWrapper();
        Map<String, Object> where = assignments(wrapper.getSqlSegment(), wrapper.getParamNameValuePairs());
        assertEquals(USER_ID, where.get("id"));
        assertEquals(TENANT, where.get("tenant_id"), "本工程没有租户拦截器，这一条必须手写");
        assertFalse(capturedSets().containsKey("tenant_id"), "逐列 SET 不能把用户搬到别的租户");
    }

    @Test
    @DisplayName("取不到操作人时不得写 updated_by：无条件写 null 会清除该列")
    void updatedByIsOnlyWrittenWhenTheOperatorIsKnown() {
        assertFalse(capturedSetsOf(
                service.userClearWrapper(TENANT, USER_ID, Set.of("email"), null)).containsKey("updated_by"),
                "同步跑在定时任务线程里没有安全上下文，这时写 updated_by 等于把上一次的操作人清掉");

        Map<String, Object> sets = capturedSetsOf(
                service.userClearWrapper(TENANT, USER_ID, Set.of("email"), "federation"));
        assertEquals("federation", sets.get("updated_by"));
    }

    @Test
    @DisplayName("每条清空语句都显式写 updated_at：update(null, wrapper) 交不出实体，自动填充不会触发")
    void clearAlwaysWritesUpdatedAt() {
        UserUpdateRequest request = new UserUpdateRequest();
        request.setEmail("");

        service.update(TENANT, USER_ID, request);

        assertNotNull(capturedSets().get("updated_at"));
    }

    @Test
    @DisplayName("词表里每个字段都被 userClearWrapper 认得：漏一个就是那一列永远清不掉")
    void wrapperRecognisesEveryClearableField() {
        for (String field : UserService.CLEARABLE_USER_FIELDS) {
            Map<String, Object> sets = capturedSetsOf(
                    service.userClearWrapper(TENANT, USER_ID, Set.of(field), null));
            assertEquals(1, sets.size() - (sets.containsKey("updated_at") ? 1 : 0),
                    field + " 之外还写了别的列: " + sets.keySet());
            String column = snakeOf(field);
            assertTrue(sets.containsKey(column),
                    field + " 在 CLEARABLE_USER_FIELDS 里，但 userClearWrapper 没有对应的 "
                            + "toClear.contains(\"" + field + "\") 分支，这一列的清空会静默失效");
            assertNull(sets.get(column), column + " 必须被写成 NULL");
        }
    }

    // ============================== CSV 导入表头 ==============================

    @Test
    @DisplayName("导入表头对照表就是 IMPORT_BASE_COLUMNS ∩ CLEARABLE_USER_FIELDS，且 snake→camel 推导正确")
    void importHeaderLookupIsDerivedFromTheTwoVocabularies() {
        Map<String, String> expected = new LinkedHashMap<>();
        expected.put("email", "email");
        expected.put("mobile", "mobile");
        expected.put("nickname", "nickname");
        expected.put("display_name", "displayName");
        expected.put("real_name", "realName");
        expected.put("gender", "gender");
        expected.put("birth_date", "birthDate");
        expected.put("employee_no", "employeeNo");
        expected.put("job_title", "jobTitle");
        expected.put("hire_date", "hireDate");
        expected.put("remark", "remark");

        assertEquals(expected, UserService.CLEARABLE_FIELD_BY_HEADER,
                "推导出的表头对照表已变更。缺少某项时该列在导入时无法清空；"
                        + "多出某项（例如 username/status）时，带空单元格的表格会清空不应变更的列");
    }

    @Test
    @DisplayName("不可清空的导入列不在对照表里：username/status/user_type/org_code 一个都不能进")
    void importHeaderLookupExcludesTheNonClearableImportColumns() {
        for (String header : List.of("username", "status", "user_type", "org_code", "initial_password",
                "mobile_country_code")) {
            assertFalse(UserService.CLEARABLE_FIELD_BY_HEADER.containsKey(header),
                    header + " 进了对照表，意味着导入时一个空单元格就会去清它");
        }
    }

    // ============================== 桩与断言辅助 ==============================

    /** 库中现存的用户：可空列均有值，使清空操作存在可清空的目标。 */
    private static UserEntity stored() {
        UserEntity user = new UserEntity();
        user.setId(USER_ID);
        user.setTenantId(TENANT);
        user.setUsername("zhangsan");
        user.setEmail("zhangsan@example.com");
        user.setMobile("13800000000");
        user.setMobileCountryCode("+86");
        user.setNickname("三哥");
        user.setDisplayName("张三");
        user.setRealName("张三");
        user.setAvatar("/assets/a.png");
        user.setGender("MALE");
        user.setBirthDate(LocalDate.of(1990, 1, 2));
        user.setLocale("zh-CN");
        user.setTimezone("Asia/Shanghai");
        user.setEmployeeNo("E001");
        user.setJobTitle("工程师");
        user.setHireDate(LocalDate.of(2020, 3, 4));
        user.setLeaveDate(LocalDate.of(2030, 5, 6));
        user.setRemark("旧备注");
        user.setStatus("ACTIVE");
        user.setUserType("EMPLOYEE");
        return user;
    }

    /** 每个可清空列都填值的请求：用于断言无字段需要清空时不额外发出语句。 */
    private static UserUpdateRequest fullyPopulated() {
        UserUpdateRequest request = new UserUpdateRequest();
        request.setEmail("zhangsan@example.com");
        request.setMobile("13800000000");
        request.setMobileCountryCode("+86");
        request.setNickname("三哥");
        request.setDisplayName("张三");
        request.setRealName("张三");
        request.setAvatar("/assets/a.png");
        request.setGender("MALE");
        request.setBirthDate(LocalDate.of(1990, 1, 2));
        request.setTimezone("Asia/Shanghai");
        request.setEmployeeNo("E001");
        request.setJobTitle("工程师");
        request.setHireDate(LocalDate.of(2020, 3, 4));
        request.setLeaveDate(LocalDate.of(2030, 5, 6));
        request.setRemark("新备注");
        request.setLocale("zh-CN");
        request.setUserType("EMPLOYEE");
        return request;
    }

    private Map<String, Object> capturedSets() {
        return capturedSetsOf(capturedWrapper());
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

    private static Map<String, Object> capturedSetsOf(LambdaUpdateWrapper<UserEntity> wrapper) {
        return assignments(wrapper.getSqlSet(), wrapper.getParamNameValuePairs());
    }

    private static Map<String, Object> assignments(String clause, Map<String, Object> params) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (Matcher matcher = ASSIGNMENT.matcher(clause == null ? "" : clause); matcher.find(); ) {
            result.put(matcher.group(1), params.get(matcher.group(2)));
        }
        return result;
    }

    /** {@code displayName} → {@code display_name}；只用于把词表名对到断言里的列名。 */
    private static String snakeOf(String camel) {
        StringBuilder snake = new StringBuilder(camel.length() + 4);
        for (int i = 0; i < camel.length(); i++) {
            char c = camel.charAt(i);
            if (Character.isUpperCase(c)) {
                snake.append('_').append(Character.toLowerCase(c));
            } else {
                snake.append(c);
            }
        }
        return snake.toString();
    }
}
