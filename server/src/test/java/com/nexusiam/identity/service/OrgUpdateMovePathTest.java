package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.dto.OrgSaveRequest;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 「编辑组织」同时移动它时，物化路径与层级必须活下来。
 *
 * <p>{@code update} 先读一行，再调 {@code move} 级联重写 {@code path}/{@code level}，
 * 最后将持有的<b>移动前</b>实体整行 {@code updateById} 回去 —— 于是节点自己的新路径被旧值覆盖，
 * 而子孙已经跟着级联改过了：父节点的路径与孩子的路径前缀对不上，组织树从此永久不一致，
 * 按祖先链继承的角色、按路径圈定的子树查询全部跟着错。</p>
 *
 * <p>另一半是父级比较：{@code Long} 用 {@code !=} 比的是引用，超出缓存范围（≥128）的两个同值装箱
 * 对象永远不相等，于是一次「什么都没改」的保存也会触发整棵子树的级联重写。</p>
 */
class OrgUpdateMovePathTest {

    private static final Long TENANT = 7L;
    private static final Long ORG_ID = 30L;
    private static final Long NEW_PARENT_ID = 1L;
    private static final String OLD_PATH = "/30/";
    private static final String NEW_PATH = "/1/30/";

    /** SET 与 WHERE 子句里赋值项的形态：{@code path=#{ew.paramNameValuePairs.MPGENVAL3}}。 */
    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private OrgMapper orgMapper;
    private OrgService service;

    /** 级联 UPDATE 是否已发生：其之前的读取取得旧路径，其之后的读取必须取得新路径。 */
    private boolean subtreeMoved;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, OrgEntity.class);
        // update 同时校验负责人与成员绑定，单独执行本类时这两张表的元数据未被初始化
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserOrgEntity.class);
    }

    @BeforeEach
    void setUp() {
        orgMapper = mock(OrgMapper.class);
        service = new OrgService(orgMapper, mock(UserMapper.class), mock(UserOrgMapper.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class),
                mock(SubjectRoleService.class), new AuthzCacheInvalidator(mock(AuthzCache.class)));
        subtreeMoved = false;
        // 按被查询的 id 与「级联是否已发生」返回对应快照，而不是按调用次数排桩：
        // move() 内部会多次 requireOrg，次数一变整个用例就假绿
        when(orgMapper.selectOne(any())).thenAnswer(invocation -> rowFor(invocation.getArgument(0)));
        when(orgMapper.updateSubtreePath(anyLong(), anyString(), anyString(), anyInt()))
                .thenAnswer(invocation -> {
                    subtreeMoved = true;
                    return 1;
                });
    }

    @AfterEach
    void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("编辑并移动：整行回写用的是移动后的 path/level，不是移动前那份快照")
    void updateKeepsTheMovedPathAndLevel() {
        OrgSaveRequest request = formRequest();
        request.setParentId(NEW_PARENT_ID);
        request.setName("研发中心（改）");
        request.setSortNo(2);

        service.update(TENANT, ORG_ID, request);

        verify(orgMapper).updateSubtreePath(eq(TENANT), eq(OLD_PATH), eq(NEW_PATH), eq(1));
        OrgEntity written = lastEntityUpdate();
        assertEquals(NEW_PATH, written.getPath(), "节点自己的新路径被旧快照覆盖，子孙却已经级联改过了");
        assertEquals(2, written.getLevel());
        assertEquals(NEW_PARENT_ID, written.getParentId());
        assertEquals("研发中心（改）", written.getName(), "表单字段仍要落库");
        assertEquals(2, written.getSortNo());
    }

    @Test
    @DisplayName("移动后的清空语句只碰它自己那三列，绝不把 path/level 一起写回去")
    void clearAfterMoveNeverTouchesPathOrLevel() {
        OrgSaveRequest request = formRequest();
        request.setParentId(NEW_PARENT_ID);
        request.setLeaderUserId(null);

        service.update(TENANT, ORG_ID, request);

        Map<String, Object> sets = capturedClearSets();
        assertTrue(sets.containsKey("leader_user_id"));
        assertFalse(sets.containsKey("path"), "清空语句不该出现 path");
        assertFalse(sets.containsKey("level"), "清空语句不该出现 level");
        assertEquals(NEW_PATH, lastEntityUpdate().getPath());
    }

    @Test
    @DisplayName("父级同值不同对象（200 超出 Long 缓存）：一次无改动保存不得触发子树级联重写")
    void equalParentIdInDifferentBoxesIsNotAMove() {
        Long storedParent = Long.valueOf(200L);
        Long requestedParent = Long.valueOf(200L);
        assertNotSame(storedParent, requestedParent, "200 超出 Long 缓存范围，两次装箱必然是不同对象");

        OrgEntity node = node();
        node.setParentId(storedParent);
        node.setPath("/200/30/");
        node.setLevel(2);
        // 覆盖 setUp 中按参数分派的 answer：when(...) 会实际调用一次 mock，
        // 向 rowFor 传入 null 参数会直接 NPE，因此改桩必须使用 doReturn 形式
        doReturn(node).when(orgMapper).selectOne(any());

        OrgSaveRequest request = formRequest();
        request.setParentId(requestedParent);
        request.setName("研发中心（改）");

        service.update(TENANT, ORG_ID, request);

        verify(orgMapper, never()).updateSubtreePath(anyLong(), anyString(), anyString(), anyInt());
        verify(orgMapper, times(1)).selectOne(any());
        OrgEntity written = lastEntityUpdate();
        assertEquals("/200/30/", written.getPath());
        assertEquals(2, written.getLevel());
        assertEquals("研发中心（改）", written.getName());
    }

    @Test
    @DisplayName("父级确实变化时才移动：级联照常发生一次")
    void genuinelyDifferentParentStillMoves() {
        OrgSaveRequest request = formRequest();
        request.setParentId(NEW_PARENT_ID);

        service.update(TENANT, ORG_ID, request);

        verify(orgMapper, times(1)).updateSubtreePath(anyLong(), anyString(), anyString(), anyInt());
    }

    // ============================== 桩与断言辅助 ==============================

    /** requireOrg 先 eq(id) 再 eq(tenantId)，从 WHERE 里把被查询的组织 id 还原出来。 */
    @SuppressWarnings("unchecked")
    private OrgEntity rowFor(Wrapper<OrgEntity> wrapper) {
        LambdaQueryWrapper<OrgEntity> query = (LambdaQueryWrapper<OrgEntity>) wrapper;
        Map<String, Object> where = assignments(query.getSqlSegment(), query.getParamNameValuePairs());
        if (NEW_PARENT_ID.equals(where.get("id"))) {
            return newParent();
        }
        OrgEntity node = node();
        if (subtreeMoved) {
            node.setParentId(NEW_PARENT_ID);
            node.setPath(NEW_PATH);
            node.setLevel(2);
        }
        return node;
    }

    private static OrgEntity node() {
        OrgEntity entity = new OrgEntity();
        entity.setId(ORG_ID);
        entity.setTenantId(TENANT);
        entity.setParentId(OrgService.ROOT_PARENT_ID);
        entity.setCode("rd");
        entity.setName("研发中心");
        entity.setType("DEPARTMENT");
        entity.setPath(OLD_PATH);
        entity.setLevel(1);
        entity.setSortNo(1);
        entity.setLeaderUserId(500L);
        entity.setPhone("010-88886666");
        entity.setEmail("hr@example.com");
        entity.setStatus("ACTIVE");
        return entity;
    }

    private static OrgEntity newParent() {
        OrgEntity entity = new OrgEntity();
        entity.setId(NEW_PARENT_ID);
        entity.setTenantId(TENANT);
        entity.setParentId(OrgService.ROOT_PARENT_ID);
        entity.setCode("hq");
        entity.setName("总公司");
        entity.setType("COMPANY");
        entity.setPath("/1/");
        entity.setLevel(1);
        entity.setStatus("ACTIVE");
        return entity;
    }

    /** 三列可空字段都带值，正常路径上不该多发一条清空语句。 */
    private static OrgSaveRequest formRequest() {
        OrgSaveRequest request = new OrgSaveRequest();
        request.setCode("rd");
        request.setName("研发中心");
        request.setType("DEPARTMENT");
        request.setSortNo(1);
        request.setLeaderUserId(500L);
        request.setPhone("010-88886666");
        request.setEmail("hr@example.com");
        request.setStatus("ACTIVE");
        return request;
    }

    /** 整行回写是最后一条 updateById：移动自己那条只带 parentId/sortNo，没移动时就只有这一条。 */
    private OrgEntity lastEntityUpdate() {
        ArgumentCaptor<OrgEntity> captor = ArgumentCaptor.forClass(OrgEntity.class);
        verify(orgMapper, atLeastOnce()).updateById(captor.capture());
        List<OrgEntity> writes = captor.getAllValues();
        return writes.get(writes.size() - 1);
    }

    private Map<String, Object> capturedClearSets() {
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Wrapper<OrgEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(orgMapper).update(isNull(), captor.capture());
        LambdaUpdateWrapper<OrgEntity> wrapper = (LambdaUpdateWrapper<OrgEntity>) captor.getValue();
        return assignments(wrapper.getSqlSet(), wrapper.getParamNameValuePairs());
    }

    private static Map<String, Object> assignments(String clause, Map<String, Object> params) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (Matcher matcher = ASSIGNMENT.matcher(clause == null ? "" : clause); matcher.find(); ) {
            result.put(matcher.group(1), params.get(matcher.group(2)));
        }
        return result;
    }
}