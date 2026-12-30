package com.nexusiam.identity.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.authz.support.AuthzCache;
import com.nexusiam.authz.support.AuthzCacheInvalidator;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.identity.dto.OrgMoveRequest;
import com.nexusiam.identity.entity.GroupMemberEntity;
import com.nexusiam.identity.entity.OrgEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.entity.UserGroupEntity;
import com.nexusiam.identity.entity.UserOrgEntity;
import com.nexusiam.identity.mapper.GroupMemberMapper;
import com.nexusiam.identity.mapper.OrgMapper;
import com.nexusiam.identity.mapper.UserGroupMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.mapper.UserOrgMapper;
import com.nexusiam.identity.support.DynamicGroupRuleEvaluator;
import com.nexusiam.session.impl.RedisLockSupport;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 主体删除 / 组织迁移对授权数据的级联处理单元测试（纯 Mockito，无 Spring 上下文/DB/Redis）。
 *
 * <p>两项约束必须成立：<b>主体删除后其角色绑定必须回收</b>，否则查不到主体的绑定
 * 会持续占用角色的成员数上限，后续成员无法加入，且错误信息为「角色成员数已达上限」；
 * <b>归属变更后这些主体的有效角色随之变化，权限缓存必须作废</b>，组织上的绑定依祖先链继承，
 * 变更父级即变更一组权限。</p>
 */
class SubjectDeletionCascadeTest {

    private static final Long TENANT = 7L;

    private AuthzCache authzCache;
    private SubjectRoleService subjectRoleService;

    /** LambdaQueryWrapper 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UserGroupEntity.class);
        TableInfoHelper.initTableInfo(assistant, GroupMemberEntity.class);
        TableInfoHelper.initTableInfo(assistant, OrgEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserOrgEntity.class);
    }

    private AuthzCacheInvalidator invalidator() {
        authzCache = mock(AuthzCache.class);
        return new AuthzCacheInvalidator(authzCache);
    }

    @Test
    @DisplayName("用户组删除：回收组上的角色绑定，并作废组员的权限缓存")
    void groupDeleteRevokesBindingsAndEvictsMemberCaches() {
        UserGroupMapper groupMapper = mock(UserGroupMapper.class);
        GroupMemberMapper memberMapper = mock(GroupMemberMapper.class);
        subjectRoleService = mock(SubjectRoleService.class);

        UserGroupService service = new UserGroupService(groupMapper, memberMapper, mock(UserMapper.class),
                mock(OrgMapper.class), mock(DynamicGroupRuleEvaluator.class), mock(RedisLockSupport.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class), invalidator(), subjectRoleService);

        UserGroupEntity group = new UserGroupEntity();
        group.setId(20L);
        group.setTenantId(TENANT);
        group.setCode("DEV");
        group.setName("研发组");
        when(groupMapper.selectOne(any())).thenReturn(group);

        GroupMemberEntity member = new GroupMemberEntity();
        member.setUserId(5L);
        member.setGroupId(20L);
        when(memberMapper.selectList(any())).thenReturn(List.of(member));

        service.delete(TENANT, 20L);

        verify(subjectRoleService).revokeAll(eq(TENANT), eq("GROUP"), eq(20L), any(), any());
        verify(authzCache).evictSubject(TENANT, "USER", 5L);
    }

    @Test
    @DisplayName("组织删除：回收组织上的角色绑定")
    void orgDeleteRevokesBindings() {
        OrgMapper orgMapper = mock(OrgMapper.class);
        UserMapper userMapper = mock(UserMapper.class);
        UserOrgMapper userOrgMapper = mock(UserOrgMapper.class);
        subjectRoleService = mock(SubjectRoleService.class);

        OrgService service = new OrgService(orgMapper, userMapper, userOrgMapper,
                mock(AuditService.class), mock(IdentityEventPublisher.class), subjectRoleService, invalidator());

        when(orgMapper.selectOne(any())).thenReturn(org(30L, 1L, "/1/"));
        when(orgMapper.selectCount(any())).thenReturn(0L);
        when(userMapper.selectCount(any())).thenReturn(0L);
        when(userOrgMapper.selectCount(any())).thenReturn(0L);

        service.delete(TENANT, 30L);

        verify(subjectRoleService).revokeAll(eq(TENANT), eq("ORG"), eq(30L), any(), any());
    }

    @Test
    @DisplayName("组织移动：子树里换了祖先链，这些人的权限缓存必须作废")
    void orgMoveEvictsCachesOfUsersUnderSubtree() {
        OrgMapper orgMapper = mock(OrgMapper.class);
        UserMapper userMapper = mock(UserMapper.class);
        UserOrgMapper userOrgMapper = mock(UserOrgMapper.class);

        OrgService service = new OrgService(orgMapper, userMapper, userOrgMapper,
                mock(AuditService.class), mock(IdentityEventPublisher.class), mock(SubjectRoleService.class),
                invalidator());

        OrgEntity node = org(30L, 1L, "/1/");
        node.setLevel(2);
        OrgEntity newParent = org(2L, 0L, "/");
        newParent.setLevel(1);
        // requireOrg(节点) → requireOrg(新父) → subtreeOrgIds 里的 requireOrg(节点)
        when(orgMapper.selectOne(any())).thenReturn(node, newParent, node);
        when(orgMapper.selectList(any())).thenReturn(List.of(org(31L, 30L, "/1/30/")));

        UserEntity primary = new UserEntity();
        primary.setId(5L);
        when(userMapper.selectList(any())).thenReturn(List.of(primary));

        UserOrgEntity bound = new UserOrgEntity();
        bound.setUserId(6L);
        bound.setOrgId(31L);
        when(userOrgMapper.selectList(any())).thenReturn(List.of(bound));

        OrgMoveRequest request = new OrgMoveRequest();
        request.setNewParentId(2L);
        service.move(TENANT, 30L, request);

        verify(authzCache).evictSubject(TENANT, "USER", 5L);
        verify(authzCache).evictSubject(TENANT, "USER", 6L);
    }

    @Test
    @DisplayName("用户删除：回收该用户名下的角色绑定")
    void userDeleteRevokesBindings() {
        UserMapper userMapper = mock(UserMapper.class);
        UserOrgMapper userOrgMapper = mock(UserOrgMapper.class);
        GroupMemberMapper groupMemberMapper = mock(GroupMemberMapper.class);
        subjectRoleService = mock(SubjectRoleService.class);

        UserService service = new UserService(userMapper, userOrgMapper, mock(OrgMapper.class),
                groupMemberMapper, mock(OrgService.class), mock(UserAttributeService.class),
                mock(PasswordService.class), mock(PasswordPolicyService.class), mock(TenantService.class),
                mock(AuditService.class), mock(IdentityEventPublisher.class),
                new org.springframework.transaction.support.TransactionTemplate(
                        mock(org.springframework.transaction.PlatformTransactionManager.class)),
                subjectRoleService, invalidator());

        UserEntity user = new UserEntity();
        user.setId(9L);
        user.setTenantId(TENANT);
        user.setUsername("zhangsan");
        user.setUuid("uuid-9");
        user.setStatus("OFFBOARDED");
        when(userMapper.selectOne(any())).thenReturn(user);

        service.delete(TENANT, 9L, false, "离职");

        ArgumentCaptor<String> reason = ArgumentCaptor.forClass(String.class);
        verify(subjectRoleService).revokeAll(eq(TENANT), eq("USER"), eq(9L), reason.capture(), any());
        assertEquals("用户已删除: 离职", reason.getValue());
    }

    private static OrgEntity org(Long id, Long parentId, String path) {
        OrgEntity org = new OrgEntity();
        org.setId(id);
        org.setTenantId(TENANT);
        org.setParentId(parentId);
        org.setPath(path);
        org.setName("组织" + id);
        org.setCode("ORG" + id);
        return org;
    }
}
