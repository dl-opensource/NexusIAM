package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.dto.OrgSaveRequest;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.spi.UserWritePort;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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
 * 组织表单中三列可空字段（负责人、联系电话、联系邮箱）的清空语义（纯 Mockito，无 Spring 上下文/DB）。
 *
 * <p>全局 {@code update-strategy: not_null} 使 {@code updateById} 将实体上为 null 的字段从
 * SET 子句中剔除，因此通过实体无法清除负责人：管理员在下拉框清空后保存返回 200、
 * 审计正常记录，重新加载时该字段仍为原值。联系电话与联系邮箱同理，且这两列会进入组织通讯录与下游同步。</p>
 *
 * <p>同时固定两条边界。<b>一、身份源同步的组织侧绝不清空</b>：{@code SyncEngine} 直接读
 * {@code SourceOrg} 的归一化 getter，组织侧没有字段映射层，连接器 SQL 未 SELECT 的列
 * 与源侧确实删除该值在报文上无法区分：未查询 {@code phone} 的语句会一次清空
 * 全租户组织的联系电话，且同步仍报成功。用户侧可安全清空的前提是映射规则显式列出该字段。</p>
 *
 * <p><b>二、{@code updated_by} 仅在能取得操作人时写入。</b>{@code update(null, wrapper)} 不提供实体，
 * 自动填充不触发；{@code updated_at} 由 DDL 上的 {@code ON UPDATE CURRENT_TIMESTAMP} 维护，
 * {@code updated_by} 没有对应机制。无条件 {@code set(updatedBy, null)} 会清除该列，
 * 而定时任务与同步线程的清空没有操作人，清除后控制台的「最后修改人」由
 * 上一次修改者变为上一次清空者，两种含义混在同一列中无法区分。</p>
 *
 * <p>断言读取 {@code LambdaUpdateWrapper} 的 SET 子句（还原为「列名 → 实参」）而非生成的 SQL 文本：
 * 断言对象是各列的写入值，SQL 排版不应影响结果。</p>
 */
class OrgServiceNullableColumnClearTest {

    private static final Long TENANT = 7L;
    private static final Long ORG_ID = 30L;
    private static final Long LEADER_ID = 500L;

    /** SET 与 WHERE 子句里赋值项的形态：{@code phone=#{ew.paramNameValuePairs.MPGENVAL3}}。 */
    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private OrgMapper orgMapper;
    private OrgService service;

    /** LambdaUpdateWrapper 的 set()/eq() 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, OrgEntity.class);
    }

    @BeforeEach
    void setUp() {
        orgMapper = mock(OrgMapper.class);
        service = new OrgService(orgMapper, mock(UserMapper.class), mock(UserOrgMapper.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));
        when(orgMapper.selectOne(any())).thenReturn(fullyConfigured());
        when(orgMapper.selectCount(any())).thenReturn(0L);
    }

    /** SecurityContextHolder 是线程局部的，surefire 复用 JVM，漏清会污染后面的测试类。 */
    @AfterEach
    void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("编辑时清空三列：负责人置 null、电话与邮箱留空白串，都必须实际发出 SET NULL")
    void consoleEditClearsBlankedLeaderPhoneAndEmail() {
        OrgSaveRequest request = formRequest();
        request.setLeaderUserId(null);
        request.setPhone("");
        request.setEmail("   ");

        service.update(TENANT, ORG_ID, request);

        Map<String, Object> sets = capturedSets();
        for (String column : List.of("leader_user_id", "phone", "email")) {
            assertTrue(sets.containsKey(column),
                    "清空 " + column + " 必须实际发出一条 SET，缺少该列表示退回实体更新");
            assertNull(sets.get(column), column + " 必须被写成 NULL");
        }
    }

    @Test
    @DisplayName("空白串与 null 在这里是同一个意思：antd 输入框被清掉提交上来的是空串，不是 null")
    void aBlankStringCountsAsAClear() {
        OrgSaveRequest request = formRequest();
        request.setPhone("  ");

        service.update(TENANT, ORG_ID, request);

        assertTrue(capturedSets().containsKey("phone"),
                "只接受 null 时，管理员清空电话提交的 '' 会被视为有值写入库，"
                        + "列表显示为空而导出与下游同步携带空字符串，两处判定无法一致");
    }

    @Test
    @DisplayName("实体更新单独表达不出「清空」：三列在实体上都是 null，not_null 策略会把它们整体剔掉")
    void entityUpdateAloneCannotExpressAClear() {
        OrgSaveRequest request = formRequest();
        request.setLeaderUserId(null);
        request.setPhone(null);
        request.setEmail(null);

        service.update(TENANT, ORG_ID, request);

        ArgumentCaptor<OrgEntity> captor = ArgumentCaptor.forClass(OrgEntity.class);
        verify(orgMapper).updateById(captor.capture());
        OrgEntity written = captor.getValue();
        assertNull(written.getLeaderUserId());
        assertNull(written.getPhone());
        assertNull(written.getEmail());
        // 上面三行即缺陷成因：实体上为 null，SQL 中不会出现任何对应列。
        // 实际落库的是下面这条独立的 SET NULL 语句。
        assertTrue(capturedSets().containsKey("leader_user_id"));
    }

    @Test
    @DisplayName("三列都有值时不发多余语句：清空是一条额外的 UPDATE，不应出现在正常路径上")
    void nothingToClearIssuesNoExtraStatement() {
        OrgSaveRequest request = formRequest();
        request.setLeaderUserId(LEADER_ID);
        request.setPhone("010-88886666");
        request.setEmail("hr@example.com");

        service.update(TENANT, ORG_ID, request);

        verify(orgMapper, never()).update(isNull(), any());
        ArgumentCaptor<OrgEntity> captor = ArgumentCaptor.forClass(OrgEntity.class);
        verify(orgMapper).updateById(captor.capture());
        assertEquals(LEADER_ID, captor.getValue().getLeaderUserId());
        assertEquals("010-88886666", captor.getValue().getPhone());
        assertEquals("hr@example.com", captor.getValue().getEmail());
    }

    @Test
    @DisplayName("身份源同步的组织侧绝不清空：连接器未 SELECT 该列与源侧确实删除在报文上无法区分")
    void upsertFromSourceNeverClears() {
        service.upsertFromSource(UserWritePort.OrgUpsertRequest.builder()
                .tenantId(TENANT)
                .existingOrgId(ORG_ID)
                .code("rd")
                .name("研发中心")
                .type("DEPARTMENT")
                .leaderUserId(null)
                .phone(null)
                .email(null)
                .idSourceId(3L)
                .externalId("dept-1")
                .operator("sync:corp-hr")
                .build());

        verify(orgMapper, never()).update(isNull(), any());
        verify(orgMapper).updateById(any(OrgEntity.class));
    }

    @Test
    @DisplayName("WHERE 必须同时带 id 与 tenant_id，且 SET 里不许出现租户列")
    void clearIsScopedToTenantAndNeverRewritesTenantColumn() {
        OrgSaveRequest request = formRequest();
        request.setLeaderUserId(null);

        service.update(TENANT, ORG_ID, request);

        LambdaUpdateWrapper<OrgEntity> wrapper = capturedWrapper();
        Map<String, Object> where = assignments(wrapper.getSqlSegment(), wrapper.getParamNameValuePairs());
        assertEquals(ORG_ID, where.get("id"));
        assertEquals(TENANT, where.get("tenant_id"), "本工程没有租户拦截器，这一条必须手写");
        assertFalse(capturedSets().containsKey("tenant_id"), "清空语句不能把组织搬到别的租户");
    }

    @Test
    @DisplayName("每次清空都写 updated_at：update(null, wrapper) 交不出实体，自动填充不会触发")
    void clearAlwaysWritesUpdatedAt() {
        OrgSaveRequest request = formRequest();
        request.setEmail(null);

        service.update(TENANT, ORG_ID, request);

        assertTrue(capturedSets().containsKey("updated_at"),
                "不显式写这一列，控制台的「更新时间」就只剩 MySQL 的 ON UPDATE，值没变时它不动");
    }

    @Test
    @DisplayName("拿得到操作人时写 updated_by")
    void updatedByIsWrittenWhenTheOperatorIsKnown() {
        givenLoggedInAs("admin");
        OrgSaveRequest request = formRequest();
        request.setPhone(null);

        service.update(TENANT, ORG_ID, request);

        assertEquals("admin", capturedSets().get("updated_by"));
    }

    @Test
    @DisplayName("取不到操作人时不写 updated_by：无条件 set(null) 会清除该列，即清除上一次实际修改人")
    void updatedByIsLeftAloneWhenTheOperatorIsUnknown() {
        SecurityContextHolder.clearContext();
        OrgSaveRequest request = formRequest();
        request.setPhone(null);

        service.update(TENANT, ORG_ID, request);

        assertFalse(capturedSets().containsKey("updated_by"),
                "定时任务与同步线程里的清空本来就没有操作人，写 null 会把「上一次是谁改的」抹成空");
    }

    // ============================== 桩与断言辅助 ==============================

    private static void givenLoggedInAs(String username) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(1L)
                .tenantId(TENANT)
                .username(username)
                .principalType("USER")
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of()));
    }

    /** 库中现存的组织：三列可空字段均有值，使清空操作存在可清空的目标。 */
    private static OrgEntity fullyConfigured() {
        OrgEntity entity = new OrgEntity();
        entity.setId(ORG_ID);
        entity.setTenantId(TENANT);
        // parentId 刻意留 null：请求同样不带 parentId，否则 update 会走 move() 级联改路径，
        // 与本测试断言的列写入语义无关
        entity.setCode("rd");
        entity.setName("研发中心");
        entity.setType("DEPARTMENT");
        entity.setPath("/" + ORG_ID + "/");
        entity.setLevel(1);
        entity.setSortNo(1);
        entity.setLeaderUserId(LEADER_ID);
        entity.setPhone("010-88886666");
        entity.setEmail("hr@example.com");
        entity.setStatus("ACTIVE");
        return entity;
    }

    /** 一份三列都留空的组织表单请求，模拟管理员在编辑弹窗里逐项清空后提交。 */
    private static OrgSaveRequest formRequest() {
        OrgSaveRequest request = new OrgSaveRequest();
        request.setCode("rd");
        request.setName("研发中心");
        request.setType("DEPARTMENT");
        request.setSortNo(1);
        request.setStatus("ACTIVE");
        return request;
    }

    /** SET 子句还原成「列名 → 实参」；清空若没走 {@code update(null, wrapper)}，这里会先失败。 */
    private Map<String, Object> capturedSets() {
        LambdaUpdateWrapper<OrgEntity> wrapper = capturedWrapper();
        return assignments(wrapper.getSqlSet(), wrapper.getParamNameValuePairs());
    }

    private LambdaUpdateWrapper<OrgEntity> capturedWrapper() {
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Wrapper<OrgEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(orgMapper).update(isNull(), captor.capture());
        Wrapper<OrgEntity> wrapper = captor.getValue();
        assertTrue(wrapper instanceof LambdaUpdateWrapper,
                "清空必须走显式 SET 的 LambdaUpdateWrapper：实体更新在 not_null 策略下清不掉可空列");
        @SuppressWarnings("unchecked")
        LambdaUpdateWrapper<OrgEntity> update = (LambdaUpdateWrapper<OrgEntity>) wrapper;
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
