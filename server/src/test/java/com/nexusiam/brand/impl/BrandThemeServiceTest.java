package com.nexusiam.brand.impl;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditService;
import com.nexusiam.brand.catalog.BrandThemeCatalog;
import com.nexusiam.brand.impl.dto.ThemeSaveRequest;
import com.nexusiam.brand.impl.entity.ConfigVersionEntity;
import com.nexusiam.brand.impl.mapper.ConfigVersionMapper;
import com.nexusiam.brand.vo.BrandThemeVO;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.identity.support.UserStatusFlow;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 自建主题的创作与发布。
 *
 * <p>{@link BrandVersionService} 用<b>真实实例</b>而不是 mock：主题的状态机就是它的状态机，
 * mock 掉之后「发布把上一版归档」「没有草稿时发布要报错」这些正是本功能赖以成立的性质就全测不到了。
 * 只有 Mapper 与审计是 mock。</p>
 */
class BrandThemeServiceTest {

    private static final Long TENANT = 7L;
    private static final Long PLATFORM = TenantContext.PLATFORM_TENANT_ID;

    private ConfigVersionMapper versionMapper;
    private AuditService auditService;
    private BrandThemeService service;

    /** library() 那一次查询实际带上的参数，用来验证租户过滤真的落到了 SQL 上而不是只在 Java 里想想。 */
    private Collection<Object> lastQueryParams;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, ConfigVersionEntity.class);
    }

    @BeforeEach
    void setUp() {
        versionMapper = mock(ConfigVersionMapper.class);
        auditService = mock(AuditService.class);
        service = new BrandThemeService(versionMapper, new BrandVersionService(versionMapper), auditService);
        lastQueryParams = List.of();
        when(versionMapper.selectOne(any())).thenReturn(null);
        stubRows();
        loginAs(TENANT, true, false);
    }

    @AfterEach
    void clearContexts() {
        // surefire 复用同一个 JVM 与同一条线程：泄漏一次，后面的用例会莫名其妙地变成平台管理员
        SecurityContextHolder.clearContext();
        TenantContext.clear();
    }

    // ============================== 可见范围 ==============================

    @Nested
    @DisplayName("平台级与租户级的隔离")
    class ScopeIsolation {

        @Test
        @DisplayName("租户管理员创作平台级主题：403，且一行都不碰库")
        void tenantAdminCannotAuthorPlatformThemes() {
            ThemeSaveRequest request = request("corp");
            request.setScope("PLATFORM");

            BizException e = assertThrows(BizException.class, () -> service.saveDraft(request));

            assertEquals(ErrorCode.FORBIDDEN, e.getErrorCode());
            verifyNoInteractions(versionMapper);
        }

        @Test
        @DisplayName("租户管理员下架平台级主题：403 —— 否则一个租户就能撤掉所有租户在用的主题")
        void tenantAdminCannotUnpublishPlatformThemes() {
            BizException e = assertThrows(BizException.class, () -> service.unpublish("corp", "PLATFORM"));

            assertEquals(ErrorCode.FORBIDDEN, e.getErrorCode());
            verifyNoInteractions(versionMapper);
        }

        @Test
        @DisplayName("平台管理员的平台级主题落在租户 0")
        void platformAdminAuthorsAtTenantZero() {
            loginAs(PLATFORM, false, true);
            ThemeSaveRequest request = request("corp");
            request.setScope("PLATFORM");

            service.saveDraft(request);

            assertEquals(PLATFORM, capturedInsert().getTenantId());
        }

        @Test
        @DisplayName("平台管理员不传 scope 也落在 0，且范围回显成 PLATFORM 而非采用请求中的 TENANT")
        void scopeLabelIsDerivedFromTheStoredTenant() {
            loginAs(PLATFORM, false, true);
            stubRows(row(PLATFORM, "corp", 1, BrandVersionService.STATE_DRAFT, snapshot("corp")));

            BrandThemeVO vo = service.saveDraft(request("corp"));

            assertEquals(PLATFORM, capturedInsert().getTenantId());
            assertEquals(BrandThemeService.SCOPE_PLATFORM, vo.getScope(),
                    "一条所有租户可见的主题不能被标成「仅本租户」");
            assertTrue(vo.isEditable());
        }

        @Test
        @DisplayName("租户管理员的主题落在自己的租户，范围是 TENANT")
        void tenantAdminAuthorsInOwnTenant() {
            stubRows(row(TENANT, "corp", 1, BrandVersionService.STATE_DRAFT, snapshot("corp")));

            BrandThemeVO vo = service.saveDraft(request("corp"));

            assertEquals(TENANT, capturedInsert().getTenantId());
            assertEquals(BrandThemeService.SCOPE_TENANT, vo.getScope());
        }

        @Test
        @DisplayName("未知范围直接拒绝，不静默当成租户级")
        void unknownScopeIsRejected() {
            ThemeSaveRequest request = request("corp");
            request.setScope("GLOBAL");

            BizException e = assertThrows(BizException.class, () -> service.saveDraft(request));

            assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
        }

        @Test
        @DisplayName("主题库只查平台 0 与自己租户，别的租户 id 一个都不进 SQL")
        void libraryReadsPlatformAndOwnTenantOnly() {
            service.library();

            assertTrue(lastQueryParams.containsAll(List.of(PLATFORM, TENANT)),
                    "平台级主题对所有租户可见，本租户的私有主题同样可见");
            assertEquals(2, lastQueryParams.stream().filter(Long.class::isInstance).count(),
                    "查询里只该有两个租户 id，多一个就是读到了别人的主题");
            assertTrue(lastQueryParams.contains(BrandVersionService.TYPE_THEME));
        }

        @Test
        @DisplayName("平台管理员未代入任何租户时只查 0")
        void platformAdminLibraryReadsTenantZeroOnly() {
            loginAs(PLATFORM, false, true);

            service.library();

            assertTrue(lastQueryParams.contains(PLATFORM));
            assertFalse(lastQueryParams.contains(TENANT));
        }
    }

    // ============================== 编码 ==============================

    @Nested
    @DisplayName("主题编码")
    class Codes {

        @Test
        @DisplayName("与内置预设同名：拒绝 —— 前端两者共用一个 code 空间")
        void codeCollidingWithABuiltInPresetIsRejected() {
            BizException e = assertThrows(BizException.class, () -> service.saveDraft(request("mono")));

            assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
            assertTrue(e.getMessage().contains("内置预设"), e.getMessage());
        }

        @Test
        @DisplayName("大写、空格、单字符、超长一律拒绝")
        void illegalCodesAreRejected() {
            for (String code : List.of("Corp", "has space", "x", "x".repeat(33), "-lead", "主题")) {
                assertEquals(ErrorCode.BAD_REQUEST,
                        assertThrows(BizException.class, () -> service.saveDraft(request(code))).getErrorCode(),
                        "应当拒绝: " + code);
            }
        }

        @Test
        @DisplayName("空编码拒绝")
        void blankCodeIsRejected() {
            assertEquals(ErrorCode.BAD_REQUEST,
                    assertThrows(BizException.class, () -> service.saveDraft(request("  "))).getErrorCode());
        }
    }

    // ============================== 取值 ==============================

    @Nested
    @DisplayName("写入校验")
    class Validation {

        @Test
        @DisplayName("非法颜色拒绝，与品牌配置同一条白名单")
        void illegalColorIsRejected() {
            ThemeSaveRequest request = request("corp");
            request.setPrimaryColor("rebeccapurple");

            assertEquals(ErrorCode.BAD_REQUEST,
                    assertThrows(BizException.class, () -> service.saveDraft(request)).getErrorCode());
        }

        @Test
        @DisplayName("非法配色方案拒绝")
        void illegalSchemeIsRejected() {
            ThemeSaveRequest request = request("corp");
            request.setColorScheme("SEPIA");

            assertEquals(ErrorCode.BAD_REQUEST,
                    assertThrows(BizException.class, () -> service.saveDraft(request)).getErrorCode());
        }

        @Test
        @DisplayName("圆角越界拒绝，上限与预设目录同一个常量")
        void radiusBeyondTheClampIsRejected() {
            for (int radius : List.of(-1, BrandThemeCatalog.MAX_BORDER_RADIUS + 1)) {
                ThemeSaveRequest request = request("corp");
                request.setBorderRadius(radius);
                assertEquals(ErrorCode.BAD_REQUEST,
                        assertThrows(BizException.class, () -> service.saveDraft(request)).getErrorCode(),
                        "应当拒绝圆角 " + radius);
            }
        }

        @Test
        @DisplayName("非法背景类型拒绝")
        void illegalBackgroundTypeIsRejected() {
            ThemeSaveRequest request = request("corp");
            request.setLoginBackgroundType("VIDEO");

            assertEquals(ErrorCode.BAD_REQUEST,
                    assertThrows(BizException.class, () -> service.saveDraft(request)).getErrorCode());
        }

        @Test
        @DisplayName("背景类型与取值必须自洽：错配存进库后界面上看不出任何异常")
        void backgroundTypeAndValueMustAgree() {
            assertRejected("COLOR", "linear-gradient(160deg,#000,#fff)");
            assertRejected("GRADIENT", "#ffffff");
            assertRejected("IMAGE", "javascript:alert(1)");
            assertRejected("IMAGE", "data:text/html;base64,PHNjcmlwdD4=");
        }

        @Test
        @DisplayName("三种自洽的背景都放行")
        void legalBackgroundsAreAccepted() {
            assertAccepted("COLOR", "#fafafa");
            assertAccepted("GRADIENT", "linear-gradient(160deg,#0a0a0a 0%,#171717 55%,#0a0a0a 100%)");
            assertAccepted("IMAGE", "/api/v1/assets/12/raw");
            assertAccepted("IMAGE", "https://cdn.example.com/bg.png");
        }

        @Test
        @DisplayName("没填的配色回落到出厂观感，而不是存一堆 null 把品牌字段清空")
        void unfilledColorsFallBackToTheFactoryLook() {
            service.saveDraft(request("corp"));

            Map<String, Object> snapshot = JsonUtils.toMap(capturedInsert().getSnapshot());
            BrandThemeCatalog.ThemePreset mono = BrandThemeCatalog.MONO;
            assertEquals(mono.primaryColor(), snapshot.get("primaryColor"));
            assertEquals(mono.secondaryColor(), snapshot.get("secondaryColor"));
            assertEquals(mono.successColor(), snapshot.get("successColor"));
            assertEquals(mono.warningColor(), snapshot.get("warningColor"));
            assertEquals(mono.errorColor(), snapshot.get("errorColor"));
            assertEquals(mono.colorScheme(), snapshot.get("colorScheme"));
            assertEquals(mono.borderRadius(), ((Number) snapshot.get("borderRadius")).intValue());
            assertEquals(mono.loginBackgroundType(), snapshot.get("loginBackgroundType"));
            assertNull(snapshot.get("fontFamily"));
            assertNull(snapshot.get("loginBackgroundValue"));
        }

        @Test
        @DisplayName("快照里没有 customCss / customJs / themeTokens：主题是数据不是代码")
        void snapshotCarriesNoExecutableFields() {
            service.saveDraft(request("corp"));

            Map<String, Object> snapshot = JsonUtils.toMap(capturedInsert().getSnapshot());
            assertFalse(snapshot.containsKey("customCss"));
            assertFalse(snapshot.containsKey("customJs"));
            assertFalse(snapshot.containsKey("customHeadHtml"));
            assertFalse(snapshot.containsKey("themeTokens"));
        }

        @Test
        @DisplayName("不选预设时底就是出厂黑白，themePreset 落成 mono")
        void withoutAPresetTheBaseIsMono() {
            service.saveDraft(request("corp"));

            assertEquals("mono", JsonUtils.toMap(capturedInsert().getSnapshot()).get("themePreset"));
        }

        @Test
        @DisplayName("以内置预设为底：只改主色，其余标量取该预设而不是全局出厂值")
        void presetSuppliesTheUnfilledScalars() {
            ThemeSaveRequest request = request("corp");
            request.setThemePreset("v4");
            request.setPrimaryColor("#ff6a00");
            service.saveDraft(request);

            Map<String, Object> snapshot = JsonUtils.toMap(capturedInsert().getSnapshot());
            BrandThemeCatalog.ThemePreset v4 = BrandThemeCatalog.presetOf("v4");
            assertEquals("v4", snapshot.get("themePreset"));
            assertEquals("#ff6a00", snapshot.get("primaryColor"));
            assertEquals(v4.secondaryColor(), snapshot.get("secondaryColor"));
            assertEquals(v4.successColor(), snapshot.get("successColor"));
            assertEquals(v4.colorScheme(), snapshot.get("colorScheme"));
            assertEquals(v4.borderRadius(), ((Number) snapshot.get("borderRadius")).intValue());
        }

        @Test
        @DisplayName("基于暗色预设不填明暗时保持 DARK——回落全局出厂值会把它填成一套亮色主题")
        void darkPresetKeepsItsScheme() {
            ThemeSaveRequest request = request("corp");
            request.setThemePreset("geek");
            service.saveDraft(request);

            Map<String, Object> snapshot = JsonUtils.toMap(capturedInsert().getSnapshot());
            assertEquals("DARK", snapshot.get("colorScheme"));
            assertEquals(0, ((Number) snapshot.get("borderRadius")).intValue());
        }

        @Test
        @DisplayName("未知的预设编码当场拒绝，不静默回落成黑白")
        void unknownPresetCodeIsRejected() {
            ThemeSaveRequest request = request("corp");
            request.setThemePreset("no-such-preset");

            assertEquals(ErrorCode.BAD_REQUEST,
                    assertThrows(BizException.class, () -> service.saveDraft(request)).getErrorCode());
        }

        private void assertRejected(String type, String value) {
            ThemeSaveRequest request = request("corp");
            request.setLoginBackgroundType(type);
            request.setLoginBackgroundValue(value);
            assertEquals(ErrorCode.BAD_REQUEST,
                    assertThrows(BizException.class, () -> service.saveDraft(request)).getErrorCode(),
                    type + " 不该接受 " + value);
        }

        private void assertAccepted(String type, String value) {
            ThemeSaveRequest request = request("corp");
            request.setLoginBackgroundType(type);
            request.setLoginBackgroundValue(value);
            service.saveDraft(request);
        }
    }

    // ============================== 库视图 ==============================

    @Nested
    @DisplayName("主题库的折叠与提示")
    class LibraryView {

        @Test
        @DisplayName("已发布版与草稿版分开返回，不合并成一份「当前主题」")
        void publishedAndDraftAreReturnedSeparately() {
            stubRows(
                    row(PLATFORM, "corp", 3, BrandVersionService.STATE_DRAFT, snapshot("corp")),
                    row(PLATFORM, "corp", 2, BrandVersionService.STATE_PUBLISHED, snapshot("corp")),
                    row(TENANT, "mine", 1, BrandVersionService.STATE_DRAFT, snapshot("mine")));

            List<BrandThemeVO> library = service.library();

            assertEquals(2, library.size());
            BrandThemeVO corp = library.get(0);
            assertEquals("corp", corp.getCode());
            assertEquals(BrandThemeService.SCOPE_PLATFORM, corp.getScope());
            assertEquals(2, corp.getPublishedVersion().intValue());
            assertEquals(3, corp.getDraftVersion().intValue());
            assertNotNull(corp.getPublished());
            assertNotNull(corp.getDraft());
            assertFalse(corp.isEditable(), "租户管理员不可编辑平台级主题");

            BrandThemeVO mine = library.get(1);
            assertEquals(BrandThemeService.SCOPE_TENANT, mine.getScope());
            assertNull(mine.getPublished(), "从未发布过的主题不能假装有一份线上版");
            assertEquals(1, mine.getDraftVersion().intValue());
            assertTrue(mine.isEditable());
        }

        @Test
        @DisplayName("平台级排在租户级前面，同范围内按编码排序")
        void platformThemesComeFirst() {
            stubRows(
                    row(TENANT, "aaa", 1, BrandVersionService.STATE_PUBLISHED, snapshot("aaa")),
                    row(PLATFORM, "zzz", 1, BrandVersionService.STATE_PUBLISHED, snapshot("zzz")));

            List<BrandThemeVO> library = service.library();

            assertEquals("zzz", library.get(0).getCode());
            assertEquals("aaa", library.get(1).getCode());
        }

        @Test
        @DisplayName("暗色基调上的深主色：提示会退回浅前景色，与 brandPrimary 同一条规则")
        void darkPrimaryOnDarkSchemeExplainsTheFallback() {
            Map<String, Object> snapshot = snapshot("night");
            snapshot.put("colorScheme", "DARK");
            snapshot.put("primaryColor", "#111111");
            stubRows(row(PLATFORM, "night", 1, BrandVersionService.STATE_PUBLISHED, snapshot));

            List<String> notes = service.library().get(0).getPublished().getNotes();

            assertTrue(notes.stream().anyMatch(note -> note.contains("浅前景色")), notes.toString());
        }

        @Test
        @DisplayName("亮色面板上对比度不足的主色：提示会退回近黑，与 brandInk 同一条规则")
        void lowContrastPrimaryExplainsTheInkFallback() {
            Map<String, Object> snapshot = snapshot("amber");
            snapshot.put("primaryColor", "#F4801A");
            stubRows(row(PLATFORM, "amber", 1, BrandVersionService.STATE_PUBLISHED, snapshot));

            List<String> notes = service.library().get(0).getPublished().getNotes();

            assertTrue(notes.stream().anyMatch(note -> note.contains("对比度不足")), notes.toString());
        }

        @Test
        @DisplayName("对比度够的主色不产生多余提示")
        void readablePrimaryHasNoContrastNote() {
            Map<String, Object> snapshot = snapshot("teal");
            snapshot.put("primaryColor", "#0d9488");
            stubRows(row(PLATFORM, "teal", 1, BrandVersionService.STATE_PUBLISHED, snapshot));

            List<String> notes = service.library().get(0).getPublished().getNotes();

            assertTrue(notes.isEmpty(), notes.toString());
        }

        @Test
        @DisplayName("图片背景要说明租户上传的背景图会盖住它")
        void imageBackgroundWarnsAboutTheUploadedAsset() {
            Map<String, Object> snapshot = snapshot("photo");
            snapshot.put("loginBackgroundType", "IMAGE");
            snapshot.put("loginBackgroundValue", "https://cdn.example.com/bg.png");
            stubRows(row(PLATFORM, "photo", 1, BrandVersionService.STATE_PUBLISHED, snapshot));

            List<String> notes = service.library().get(0).getPublished().getNotes();

            assertTrue(notes.stream().anyMatch(note -> note.contains("登录背景图")), notes.toString());
        }
    }

    // ============================== 发布 / 下架 ==============================

    @Nested
    @DisplayName("发布与下架")
    class PublishLifecycle {

        @Test
        @DisplayName("没有草稿时发布报错，而不是发布出一套空主题")
        void publishWithoutADraftFails() {
            BizException e = assertThrows(BizException.class, () -> service.publish("corp", null, null, null));

            assertEquals(ErrorCode.CONFIG_PUBLISH_FAILED, e.getErrorCode());
        }

        @Test
        @DisplayName("发布最新草稿：状态转 PUBLISHED 并写审计")
        void publishPromotesTheLatestDraft() {
            ConfigVersionEntity draft = row(TENANT, "corp", 4, BrandVersionService.STATE_DRAFT, snapshot("corp"));
            when(versionMapper.selectOne(any())).thenReturn(draft);
            stubRows(row(TENANT, "corp", 4, BrandVersionService.STATE_PUBLISHED, snapshot("corp")));

            BrandThemeVO vo = service.publish("corp", null, null, "首次上线");

            assertEquals(BrandVersionService.STATE_PUBLISHED, draft.getState());
            assertNotNull(draft.getPublishedAt());
            assertEquals(4, vo.getPublishedVersion().intValue());
            assertEquals("brand.theme.publish", capturedAudit().getAction());
        }

        @Test
        @DisplayName("回滚必须指定版本号")
        void rollbackRequiresAVersion() {
            assertEquals(ErrorCode.BAD_REQUEST,
                    assertThrows(BizException.class, () -> service.rollback("corp", null, null)).getErrorCode());
        }

        @Test
        @DisplayName("没有已发布版本时下架报错，而不是静默成功")
        void unpublishWithoutAPublishedVersionFails() {
            when(versionMapper.update(any(), any())).thenReturn(0);

            BizException e = assertThrows(BizException.class, () -> service.unpublish("corp", null));

            assertEquals(ErrorCode.CONFIG_NOT_FOUND, e.getErrorCode());
        }

        @Test
        @DisplayName("下架把已发布版转归档并写审计")
        void unpublishArchivesAndAudits() {
            when(versionMapper.update(any(), any())).thenReturn(1);

            service.unpublish("corp", null);

            AuditEvent event = capturedAudit();
            assertEquals("brand.theme.unpublish", event.getAction());
            assertEquals("corp", event.getTargetId(), "targetId 要是主题编码，版本号混进去会让每个版本各成一个审计目标");
        }
    }

    // ============================== 夹具 ==============================

    private ConfigVersionEntity capturedInsert() {
        ArgumentCaptor<ConfigVersionEntity> captor = ArgumentCaptor.forClass(ConfigVersionEntity.class);
        verify(versionMapper).insert(captor.capture());
        return captor.getValue();
    }

    private AuditEvent capturedAudit() {
        ArgumentCaptor<AuditEvent> captor = ArgumentCaptor.forClass(AuditEvent.class);
        verify(auditService).record(captor.capture());
        return captor.getValue();
    }

    /**
     * 用 doAnswer 而不是 when(...).thenAnswer：后者在重新打桩时会真的调一次 mock，
     * 于是上一次注册的 answer 拿着 null 参数跑起来，整批用例以 NPE 告终。
     */
    private void stubRows(ConfigVersionEntity... rows) {
        List<ConfigVersionEntity> list = List.of(rows);
        doAnswer(call -> {
            lastQueryParams = paramsOf(call.getArgument(0));
            return new ArrayList<>(list);
        }).when(versionMapper).selectList(any());
    }

    /**
     * 取查询实际带上的参数。
     *
     * <p>必须先渲染一次 SQL：{@code paramNameValuePairs} 是在 {@code getSqlSegment()} 里
     * 逐个 formatParam 填进去的，链式调用 {@code .in(...)} 只是攒了个待渲染的片段，
     * 不先渲染就永远读到一张空 map，断言会假通过。</p>
     */
    private static Collection<Object> paramsOf(Wrapper<ConfigVersionEntity> wrapper) {
        if (wrapper == null) {
            return List.of();
        }
        LambdaQueryWrapper<ConfigVersionEntity> lambda = (LambdaQueryWrapper<ConfigVersionEntity>) wrapper;
        lambda.getTargetSql();
        return new ArrayList<>(lambda.getParamNameValuePairs().values());
    }

    private static ThemeSaveRequest request(String code) {
        ThemeSaveRequest request = new ThemeSaveRequest();
        request.setCode(code);
        request.setName("企业夜间");
        return request;
    }

    private static Map<String, Object> snapshot(String code) {
        Map<String, Object> snapshot = new LinkedHashMap<>();
        snapshot.put("code", code);
        snapshot.put("name", "企业夜间");
        snapshot.put("primaryColor", "#111111");
        snapshot.put("secondaryColor", "#666666");
        snapshot.put("successColor", "#237804");
        snapshot.put("warningColor", "#ad6800");
        snapshot.put("errorColor", "#a8071a");
        snapshot.put("colorScheme", "LIGHT");
        snapshot.put("borderRadius", 2);
        snapshot.put("loginBackgroundType", "COLOR");
        return snapshot;
    }

    private static ConfigVersionEntity row(Long tenantId, String code, int version, String state,
                                           Map<String, Object> snapshot) {
        ConfigVersionEntity entity = new ConfigVersionEntity();
        entity.setTenantId(tenantId);
        entity.setConfigType(BrandVersionService.TYPE_THEME);
        entity.setConfigKey(code);
        entity.setVersion(version);
        entity.setState(state);
        entity.setSnapshot(JsonUtils.toJson(snapshot));
        entity.setCreatedAt(LocalDateTime.now());
        entity.setCreatedBy("tester");
        if (BrandVersionService.STATE_PUBLISHED.equals(state)) {
            entity.setPublishedAt(LocalDateTime.now());
            entity.setPublishedBy("tester");
        }
        return entity;
    }

    private static void loginAs(Long tenantId, boolean tenantAdmin, boolean platformAdmin) {
        UserPrincipal principal = UserPrincipal.builder()
                .id(1L)
                .tenantId(tenantId)
                .username(platformAdmin ? "ops" : "tenant-admin")
                .principalType(UserPrincipal.TYPE_USER)
                .status(UserStatusFlow.ACTIVE)
                .tenantAdmin(tenantAdmin)
                .platformAdmin(platformAdmin)
                .build();
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(principal, null, List.of()));
        // 平台管理员的 currentTenantId 走 TenantContext.effectiveTenantId，没有 Ctx 会直接抛异常
        TenantContext.set(TenantContext.Ctx.builder()
                .tenantId(tenantId)
                .userId(1L)
                .username(principal.getUsername())
                .platformAdmin(platformAdmin)
                .build());
    }
}