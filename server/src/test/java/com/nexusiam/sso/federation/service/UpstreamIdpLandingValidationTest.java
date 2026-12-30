package com.nexusiam.sso.federation.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.tenant.TenantResolver;
import com.nexusiam.identity.service.OrgService;
import com.nexusiam.meta.IamFieldCatalog;
import com.nexusiam.sso.federation.dto.UpstreamIdpSaveRequest;
import com.nexusiam.sso.federation.entity.UpstreamIdpEntity;
import com.nexusiam.sso.federation.mapper.UpstreamIdpMapper;
import com.nexusiam.sso.federation.provider.FederationCache;
import com.nexusiam.sso.federation.provider.ProviderAdapter;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.entity.IdSourceEntity;
import com.nexusiam.sync.mapper.IdSourceMapper;
import com.nexusiam.sync.mapper.UserLinkMapper;
import com.nexusiam.sync.service.SourceConfigSecrets;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 上游 IdP 组织落地配置的<b>保存期</b>校验（纯 Mockito，无 Spring / 无 DB）。
 *
 * <p>这一组配置在运行时是「解析不出就回落、记一条 WARN、登录继续」的软失败。软失败本身是对的：
 * 一次登录不能因为部门没挂上而被拒在门外。但代价是<b>配错的表现与没配完全一样</b>——
 * 界面照常显示「已配置」，人照常登进来，只有部门永远不对。运行时抓不到这种错，只能由保存期拦住。</p>
 *
 * <p>因此每一条反向用例都断言两件事：错误码，以及错误信息里带上管理员能照着改的具体名字
 * （模式值、身份源 ID、源名、当前值）。只报「参数非法」等于把人推向去查上游 IdP 的日志。</p>
 */
class UpstreamIdpLandingValidationTest {

    private static final Long TENANT = 7L;
    private static final Long SOURCE_ID = 77L;
    private static final String TYPE = "OIDC";

    private IdSourceMapper idSourceMapper;
    private UpstreamIdpMapper idpMapper;
    private UpstreamIdpService service;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, UpstreamIdpEntity.class);
    }

    @BeforeEach
    void setUp() {
        ProviderAdapter adapter = mock(ProviderAdapter.class);
        when(adapter.type()).thenReturn(TYPE);
        when(adapter.catalog()).thenReturn(ProviderCatalogVO.builder().type(TYPE).fields(List.of()).build());
        ProviderRegistry providerRegistry = mock(ProviderRegistry.class);
        when(providerRegistry.require(TYPE)).thenReturn(adapter);

        SourceConfigSecrets secrets = mock(SourceConfigSecrets.class);
        when(secrets.mergeSecrets(any(), any())).thenAnswer(call -> call.getArgument(0));
        when(secrets.encryptTree(eq(TENANT), any())).thenAnswer(call -> call.getArgument(1));

        idSourceMapper = mock(IdSourceMapper.class);
        idpMapper = mock(UpstreamIdpMapper.class);
        when(idpMapper.selectCount(any())).thenReturn(0L);
        service = new UpstreamIdpService(idpMapper, mock(UserLinkMapper.class), idSourceMapper,
                providerRegistry, secrets, mock(FederationCache.class), mock(AuditService.class),
                mock(TenantResolver.class), mock(OrgService.class), mock(RoleService.class),
                mock(IamFieldCatalog.class));
    }

    // ============================== 合法组合 ==============================

    @Test
    @DisplayName("来源身份源存在、启用、分类含 ORG，路径合法：三列原样落库")
    void aCoherentConfigurationIsPersistedAsIs() {
        givenSource(source("ACTIVE", "USER,ORG,ROLE"));

        UpstreamIdpEntity saved = create("FOLLOW", SOURCE_ID, "user.department_id");

        assertEquals("FOLLOW", saved.getOrgLandingMode());
        assertEquals(SOURCE_ID, saved.getOrgSourceId());
        assertEquals("user.department_id", saved.getOrgClaimPath());
    }

    @Test
    @DisplayName("模式留空即 OFF：不查身份源、不查路径，存量上游的行为不变")
    void blankModeMeansOffAndSkipsEveryCheck() {
        // 刻意不给身份源桩：OFF 这条路上任何一次 selectOne 都会返回 null，进而被误报成「源不存在」
        UpstreamIdpEntity saved = create(null, null, null);

        assertEquals(UpstreamIdpService.LANDING_OFF, saved.getOrgLandingMode(),
                "OFF 是列默认值，必须显式落下去，NULL 会让「没配」与「补列之前的旧行」在库里无法区分");
        assertNull(saved.getOrgSourceId());
        assertNull(saved.getOrgClaimPath());
    }

    @Test
    @DisplayName("数据分类为 NULL 算覆盖 ORG：那是补分类列之前的存量源，默认全同步")
    void aSourceWithoutDataTypeColumnIsTreatedAsSyncingEverything() {
        givenSource(source("ACTIVE", null));

        assertEquals(SOURCE_ID, create("FIRST_ONLY", SOURCE_ID, "department").getOrgSourceId());
    }

    // ============================== 保存期硬拒 ==============================

    @Test
    @DisplayName("非 OFF 却没选来源身份源：当场拒绝，错误里带模式名")
    void landingModeWithoutASourceIsRejected() {
        BizException ex = assertThrows(BizException.class, () -> create("FOLLOW", null, "department"));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("orgSourceId"), ex.getMessage());
        assertTrue(ex.getMessage().contains("FOLLOW"), "错误里要带上被拒绝的模式值，否则多行配置时无从对照");
    }

    @Test
    @DisplayName("来源身份源不存在或不属于本租户：NOT_FOUND，不当作「解析不出」放过去")
    void unknownSourceIsRejected() {
        when(idSourceMapper.selectOne(any())).thenReturn(null);

        BizException ex = assertThrows(BizException.class, () -> create("FOLLOW", SOURCE_ID, "department"));

        assertEquals(ErrorCode.NOT_FOUND.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains(String.valueOf(SOURCE_ID)),
                "要把被指名的身份源 ID 说回去，管理员才知道是选错了还是那个源被删了: " + ex.getMessage());
    }

    @Test
    @DisplayName("来源身份源已停用：拒绝，因为它的组织树不会再同步进来")
    void disabledSourceIsRejected() {
        givenSource(source("DISABLED", "USER,ORG"));

        BizException ex = assertThrows(BizException.class, () -> create("FOLLOW", SOURCE_ID, "department"));

        assertEquals(ErrorCode.OPERATION_NOT_ALLOWED.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("钉钉人事"), "错误里要带源名，使管理员能在身份源列表里直接定位那一行: "
                + ex.getMessage());
    }

    @Test
    @DisplayName("来源身份源没勾选「组织」分类：拒绝——IAM 里根本没有它的部门可解析")
    void sourceThatDoesNotSyncOrgsIsRejected() {
        givenSource(source("ACTIVE", "USER,ROLE"));

        BizException ex = assertThrows(BizException.class, () -> create("PRIMARY_ONLY", SOURCE_ID, "department"));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("ORG"), ex.getMessage());
    }

    @Test
    @DisplayName("来源身份源是纯出站的：拒——它只把 IAM 的组织推出去，部门树从来不会进来")
    void outboundSourceCannotFeedOrgLanding() {
        // 这个组合在界面上选得到（分类勾了 ORG、源也启用），但结果只是每次登录静默回落
        givenSource(source("ACTIVE", "USER,ORG", "OUTBOUND"));

        BizException ex = assertThrows(BizException.class, () -> create("FOLLOW", SOURCE_ID, "department"));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("OUTBOUND"), ex.getMessage());
        assertTrue(ex.getMessage().contains("钉钉人事"), "要带源名，否则管理员分不清被拒的是哪一个源: "
                + ex.getMessage());
    }

    @Test
    @DisplayName("双向源可以当组织来源：BIDIRECTIONAL 也会把组织送进 IAM")
    void bidirectionalSourceIsAccepted() {
        givenSource(source("ACTIVE", "ORG", SyncConstants.DIRECTION_BIDIRECTIONAL));

        assertEquals(SOURCE_ID, create("FOLLOW", SOURCE_ID, "department").getOrgSourceId());
    }

    @Test
    @DisplayName("方向留空按入站处理：那是列默认值，补方向之前的存量源都在这一档")
    void blankDirectionIsTreatedAsInbound() {
        givenSource(source("ACTIVE", "ORG"));

        assertEquals(SOURCE_ID, create("FOLLOW", SOURCE_ID, "department").getOrgSourceId());
    }

    @Test
    @DisplayName("非 OFF 却不填 claim 路径：拒绝")
    void landingModeWithoutAClaimPathIsRejected() {
        givenSource(source("ACTIVE", "ORG"));

        BizException ex = assertThrows(BizException.class, () -> create("FOLLOW", SOURCE_ID, "  "));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("orgClaimPath"), ex.getMessage());
    }

    @Test
    @DisplayName("claim 路径词法非法：当场拒绝，不留到每次登录都静默走回落")
    void illegalClaimPathIsRejected() {
        givenSource(source("ACTIVE", "ORG"));

        // 空格、方括号、以点开头/结尾、超长，全都不是一棵能解析出来的路径
        for (String bad : List.of("dept id", "department[0]", ".department", "department.", "user..dept")) {
            BizException ex = assertThrows(BizException.class, () -> create("FOLLOW", SOURCE_ID, bad),
                    "非法路径应当被拒绝: " + bad);
            assertTrue(ex.getMessage().contains(bad), "错误信息要带上被拒绝的原值: " + ex.getMessage());
        }
    }

    @Test
    @DisplayName("模式取值非法：拒绝，不给界面留下一个读不出来的库里值")
    void unknownModeIsRejected() {
        BizException ex = assertThrows(BizException.class, () -> create("EVERY_TIME", SOURCE_ID, "department"));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("EVERY_TIME"), ex.getMessage());
    }

    // ============================== 桩与断言辅助 ==============================

    private void givenSource(IdSourceEntity source) {
        when(idSourceMapper.selectOne(any())).thenReturn(source);
    }

    private static IdSourceEntity source(String status, String dataTypes) {
        return source(status, dataTypes, null);
    }

    private static IdSourceEntity source(String status, String dataTypes, String direction) {
        return IdSourceEntity.builder()
                .id(SOURCE_ID)
                .tenantId(TENANT)
                .name("钉钉人事")
                .type("DINGTALK")
                .status(status)
                .dataTypes(dataTypes)
                .direction(direction)
                .build();
    }

    /** 走完整条 create 链路，取真正交给 mapper 的那一行实体。 */
    private UpstreamIdpEntity create(String mode, Long orgSourceId, String claimPath) {
        UpstreamIdpSaveRequest request = new UpstreamIdpSaveRequest();
        request.setCode("corp-oidc");
        request.setName("公司 OIDC");
        request.setType(TYPE);
        request.setConfig(Map.of());
        request.setOrgLandingMode(mode);
        request.setOrgSourceId(orgSourceId);
        request.setOrgClaimPath(claimPath);
        service.create(TENANT, request);

        ArgumentCaptor<UpstreamIdpEntity> captor = ArgumentCaptor.forClass(UpstreamIdpEntity.class);
        verify(idpMapper).insert(captor.capture());
        return captor.getValue();
    }
}
