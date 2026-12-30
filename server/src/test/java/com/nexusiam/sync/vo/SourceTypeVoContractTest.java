package com.nexusiam.sync.vo;

import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ConnectorRegistry;
import com.nexusiam.sync.connector.DatabaseConnector;
import com.nexusiam.sync.connector.ObjectSyncConfig;
import com.nexusiam.sync.service.SourceConfigValidator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * 下发给控制台的「六类对象同步契约」。
 *
 * <p>这份契约是控制台渲染映射编辑器的唯一依据：哪几个字段是入站定位字段、哪一类是关系类、
 * 哪几个字段出站不写回，全部由后端计算。前端重复维护一份时，管理员照界面提示填完仍可能被保存期闸门拒绝 ——
 * 而闸门读的正是 {@link ObjectSyncConfig#inboundKeyGroupsOf}，两边必须是同一份数据。</p>
 */
class SourceTypeVoContractTest {

    /** capabilities 为 null 时 from 仍然要能出契约：类型元数据不依赖连接器是否已注册。 */
    private static SourceConfigValidator validator() {
        return new SourceConfigValidator(mock(ConnectorRegistry.class));
    }

    @Test
    @DisplayName("DATABASE 下发六类契约，顺序即同步执行顺序：两端先于关系")
    void databaseCarriesAllSixObjectTypesInExecutionOrder() {
        SourceTypeVO vo = SourceTypeVO.from(validator().contract(DatabaseConnector.TYPE_DATABASE));

        // capabilities 来自连接器注册表，测试里没有注册，所以 available 为假；
        // 契约仍要下发 —— 控制台渲染表单不该依赖连接器 bean 是否在场
        assertFalse(vo.available());
        assertEquals(6, vo.objectTypes().size());
        assertEquals(List.of(SyncConstants.OBJECT_ORG, SyncConstants.OBJECT_USER,
                        SyncConstants.OBJECT_USER_ORG, SyncConstants.OBJECT_PERMISSION,
                        SyncConstants.OBJECT_ROLE, SyncConstants.OBJECT_ROLE_PERMISSION),
                vo.objectTypes().stream().map(SourceTypeVO.ObjectSyncTypeVO::objectType).toList(),
                "顺序必须与 ObjectSyncConfig.OBJECT_TYPES 一致：两端要先于关系落库");
    }

    @Test
    @DisplayName("DATABASE 没有专有推送键：六类对象的推送目标全在 config.objects，这里只剩四个通用键")
    void databaseCarriesNoTypeSpecificPushKeys() {
        SourceTypeVO vo = SourceTypeVO.from(validator().contract(DatabaseConnector.TYPE_DATABASE));

        assertEquals(Set.of(), vo.pushKeys(),
                "早先那五个平铺的用户推送键（table / primaryKeyColumn / columnMapping / "
                        + "statusValueActive / statusValueDisabled）已删除：它们与 objects.USER "
                        + "描述同一个目标，留着就会有一份「改了不生效」的配置");
        assertTrue(vo.knownKeys().contains(ObjectSyncConfig.KEY_OBJECTS));
    }

    @Test
    @DisplayName("关系类标记与入站定位字段直接取自 ObjectSyncConfig，不是前端另行维护的一份")
    void relationFlagsAndInboundKeysComeFromTheSameSourceAsTheSaveTimeGate() {
        SourceTypeVO vo = SourceTypeVO.from(validator().contract(DatabaseConnector.TYPE_DATABASE));

        for (SourceTypeVO.ObjectSyncTypeVO objectType : vo.objectTypes()) {
            assertEquals(ObjectSyncConfig.RELATION_TYPES.contains(objectType.objectType()),
                    objectType.relation(), objectType.objectType());
            assertEquals(ObjectSyncConfig.inboundKeyGroupsOf(objectType.objectType()),
                    objectType.inboundKeys(), objectType.objectType());
            assertFalse(objectType.label().isBlank(), objectType.objectType() + " 缺中文标签");
        }

        SourceTypeVO.ObjectSyncTypeVO userOrg = vo.objectTypes().stream()
                .filter(item -> SyncConstants.OBJECT_USER_ORG.equals(item.objectType()))
                .findFirst().orElseThrow();
        assertTrue(userOrg.relation(), "关系类的主键列要填两个，控制台据此提示");
        assertEquals(List.of(List.of("userExternalId", "username"), List.of("orgExternalId", "orgCode")),
                userOrg.inboundKeys());
    }

    @Test
    @DisplayName("角色与权限点的入站定位字段只有编码：客户方那张表常常只有一列自然键")
    void roleAndPermissionOnlyRequireACode() {
        SourceTypeVO vo = SourceTypeVO.from(validator().contract(DatabaseConnector.TYPE_DATABASE));

        for (String objectType : List.of(SyncConstants.OBJECT_ROLE, SyncConstants.OBJECT_PERMISSION)) {
            assertEquals(List.of(List.of("code")), vo.objectTypes().stream()
                            .filter(item -> objectType.equals(item.objectType()))
                            .findFirst().orElseThrow()
                            .inboundKeys(),
                    objectType + " 强制要求外部标识的话，「把 IAM 自建的角色推出去」这个形态完全无法配置");
        }
        assertEquals(List.of(List.of("externalId", "code")), vo.objectTypes().stream()
                .filter(item -> SyncConstants.OBJECT_ORG.equals(item.objectType()))
                .findFirst().orElseThrow().inboundKeys());
    }

    @Test
    @DisplayName("入站专用字段只挂在用户那一类上，其余五类是空列表而不是 null")
    void inboundOnlyFieldsAreListedForUsersOnly() {
        SourceTypeVO vo = SourceTypeVO.from(validator().contract(DatabaseConnector.TYPE_DATABASE));

        for (SourceTypeVO.ObjectSyncTypeVO objectType : vo.objectTypes()) {
            List<String> expected = SyncConstants.OBJECT_USER.equals(objectType.objectType())
                    ? ObjectSyncConfig.USER_INBOUND_ONLY
                    : List.of();
            assertEquals(expected, objectType.inboundOnlyFields(), objectType.objectType());
        }
        assertEquals(List.of("hireDate", "lastModified"), vo.objectTypes().stream()
                .filter(item -> SyncConstants.OBJECT_USER.equals(item.objectType()))
                .findFirst().orElseThrow().inboundOnlyFields());
    }

    @Test
    @DisplayName("不支持统一对象配置的类型下发空列表，判据是契约里认不认 objects 这个键")
    void typesWithoutTheObjectsKeyGetAnEmptyList() {
        SourceTypeVO ldap = SourceTypeVO.from(validator().contract("LDAP"));

        assertEquals(List.of(), ldap.objectTypes());
        assertFalse(ldap.knownKeys().contains(ObjectSyncConfig.KEY_OBJECTS));
    }

    @Test
    @DisplayName("类型合法但连接器未注册时的降级视图：八项都给得出，对象契约为空")
    void unavailableTypeStillProducesACompleteVo() {
        SourceTypeVO vo = SourceTypeVO.unavailable("SCIM");

        assertFalse(vo.available());
        assertEquals("SCIM", vo.type());
        assertEquals(List.of(), vo.objectTypes());
        assertEquals(Set.of(), vo.knownKeys());
        assertEquals(Set.of(), vo.pushKeys());
        assertNull(SourceTypeVO.from(null), "契约为 null 时不给视图，调用方据此降级");
    }
}
