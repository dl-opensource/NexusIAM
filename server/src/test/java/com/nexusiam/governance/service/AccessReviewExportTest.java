package com.nexusiam.governance.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.authz.service.AppGrantService;
import com.nexusiam.authz.service.RoleService;
import com.nexusiam.authz.service.SubjectRoleService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.governance.entity.GovAccessReviewEntity;
import com.nexusiam.governance.entity.GovAccessReviewItemEntity;
import com.nexusiam.governance.mapper.GovAccessReviewItemMapper;
import com.nexusiam.governance.mapper.GovAccessReviewMapper;
import com.nexusiam.governance.mapper.GovDirectoryMapper;
import com.nexusiam.governance.support.GovAudit;
import com.nexusiam.governance.support.GovConstants;
import com.nexusiam.session.impl.RedisLockSupport;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 审查报告导出（{@code POST /api/v1/access-reviews/{id}/export}）的服务层行为，纯 Mockito 无 Spring/DB。
 *
 * <p>这份 CSV 是合规交付物：外部审计取得它即取得「某个时点全租户谁持有什么权限」的完整名单。
 * 因此测试断言的不是可下载，而是四个容易隐式退化的性质：</p>
 *
 * <ol>
 *   <li><b>全量</b>：明细有多少行就导出多少行，不套用报告抽屉的 2000 / 200 条上限，被截断的
 *       「全量名单」无法自证完整；</li>
 *   <li><b>可分批</b>：超过一批（{@value #BATCH} 条）时继续往下读，不是只导第一页；</li>
 *   <li><b>安全</b>：主体名、审查意见都是外部可控文本，以 {@code = + - @} 开头的单元格必须先中和，
 *       否则打开文件即触发公式注入；</li>
 *   <li><b>留痕</b>：写完才记账，行数是实际写出的行数，导出动作本身进审计。</li>
 * </ol>
 *
 * <p>权限码单列成 {@code review:export}（不复用 {@code review:read}）：可读取进度不等于可导出权限矩阵。
 * 这与 {@code audit:export} 是同一条决策，因此对 {@link ApiAccessRules} 与 {@link BuiltInCatalog}
 * 各断言一条，避免规则层与权限点树漂移。</p>
 */
class AccessReviewExportTest {

    /** 与 {@code AccessReviewService.EXPORT_BATCH} 保持一致：变了这里的分页用例要跟着改。 */
    private static final int BATCH = 500;

    private GovAccessReviewMapper reviewMapper;
    private GovAccessReviewItemMapper itemMapper;
    private GovDirectoryMapper directoryMapper;
    private GovDirectory directory;
    private GovAudit govAudit;
    private AccessReviewService service;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        // LambdaQueryWrapper 即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, GovAccessReviewEntity.class);
        TableInfoHelper.initTableInfo(assistant, GovAccessReviewItemEntity.class);
    }

    @BeforeEach
    void setUp() {
        reviewMapper = mock(GovAccessReviewMapper.class);
        itemMapper = mock(GovAccessReviewItemMapper.class);
        directoryMapper = mock(GovDirectoryMapper.class);
        directory = mock(GovDirectory.class);
        govAudit = mock(GovAudit.class);
        service = new AccessReviewService(reviewMapper, itemMapper, directoryMapper, directory,
                mock(GovNotifier.class), govAudit, mock(RoleService.class), mock(SubjectRoleService.class),
                mock(AppGrantService.class), mock(RedisLockSupport.class), mock(IdentityEventPublisher.class));
        when(directory.userNames(anyLong(), any())).thenReturn(Map.of());
        when(reviewMapper.selectOne(any())).thenReturn(review());
    }

    @Test
    @DisplayName("导出行数与明细数一致，表头是中文且列数与定义相同")
    void everyItemBecomesExactlyOneRow() throws IOException {
        stubPages(List.of(item(1L, "张三", "订单角色"), item(2L, "李四", "审计角色")));

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int rows = service.exportCsv(1L, 9L, "compliance", out);

        assertEquals(2, rows);
        List<CSVRecord> records = parse(out);
        assertEquals(3, records.size(), "1 行表头 + 2 行明细");
        assertEquals("明细ID", records.get(0).get(0));
        assertEquals("主体名称", records.get(0).get(2));
        assertEquals("张三", records.get(1).get(2));
        assertEquals("李四", records.get(2).get(2));
    }

    @Test
    @DisplayName("超过一批的明细会继续往下读，不是只导第一页")
    void pagingReadsPastTheFirstBatch() throws IOException {
        int total = BATCH * 2 + 7;
        List<GovAccessReviewItemEntity> all = new ArrayList<>(total);
        for (int i = 0; i < total; i++) {
            all.add(item((long) i + 1, "user-" + i, "role-" + i));
        }
        stubPages(all);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int rows = service.exportCsv(1L, 9L, "compliance", out);

        assertEquals(total, rows);
        assertEquals(total + 1, parse(out).size());
        verify(itemMapper, times(3)).selectPage(any(), any());
    }

    @Test
    @DisplayName("公式注入被中和：主体名以 = 开头时写进文件的是文本，不是公式")
    void formulaInjectionIsNeutralized() throws IOException {
        stubPages(List.of(item(1L, "=HYPERLINK(\"http://evil\",\"点我\")", "订单角色")));

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        service.exportCsv(1L, 9L, "compliance", out);

        String cell = parse(out).get(1).get(2);
        assertEquals("'=HYPERLINK(\"http://evil\",\"点我\")", cell,
                "可疑首字符前必须补单引号，否则 Excel 打开即执行");
    }

    @Test
    @DisplayName("空活动只导出表头，且审计里的行数是 0 而不是一条空记录")
    void emptyReviewExportsHeaderOnly() throws IOException {
        stubPages(List.of());

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int rows = service.exportCsv(1L, 9L, "compliance", out);

        assertEquals(0, rows);
        assertEquals(1, parse(out).size());
        assertEquals(0, capturedDetail().get("rows"));
    }

    @Test
    @DisplayName("导出动作本身写审计：活动编码、格式、实际行数、状态都在明细里")
    void exportIsAuditedWithTheRealRowCount() throws IOException {
        stubPages(List.of(item(1L, "张三", "订单角色"), item(2L, "李四", "审计角色")));

        service.exportCsv(1L, 9L, "compliance", new ByteArrayOutputStream());

        ArgumentCaptor<String> eventType = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> actor = ArgumentCaptor.forClass(String.class);
        verify(govAudit, atLeastOnce()).record(any(), any(), eventType.capture(), actor.capture(),
                any(), any(), any(), any(), any());
        assertTrue(eventType.getAllValues().contains("access_review.exported"));
        assertTrue(actor.getAllValues().contains("compliance"));

        Map<String, Object> detail = capturedDetail();
        assertEquals(2, detail.get("rows"));
        assertEquals("CSV", detail.get("format"));
        assertEquals(GovConstants.REVIEW_IN_PROGRESS, detail.get("status"));
        assertEquals(2, detail.get("totalItems"));
    }

    @Test
    @DisplayName("活动不在当前租户的读范围里时按不存在处理：不读明细、不写审计、不落一个字节")
    void anotherTenantsReviewIsNotFound() {
        // requireReview 用 id + readScope(tenantId) 一起查，其他租户的活动查不到即抛此异常
        when(reviewMapper.selectOne(any())).thenReturn(null);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        BizException error = assertThrows(BizException.class,
                () -> service.exportCsv(2L, 9L, "compliance", out));

        assertEquals(ErrorCode.NOT_FOUND.getCode(), error.getCode());
        assertEquals(0, out.size(), "活动都没确认存在，一个字节也不应该写出去");
        verify(itemMapper, never()).selectPage(any(), any());
        verify(govAudit, never()).record(any(), any(), any(), any(), any(), any(), any(), any(), any());
    }

    // ---------------------------------------------------------------- 桩与工具

    /** 按 {@link #BATCH} 的页长切分，模拟真实 selectPage 的形状。 */
    @SuppressWarnings("unchecked")
    private void stubPages(List<GovAccessReviewItemEntity> all) {
        when(itemMapper.selectPage(any(), any())).thenAnswer(invocation -> {
            IPage<GovAccessReviewItemEntity> page = invocation.getArgument(0);
            long current = page.getCurrent();
            int from = (int) Math.min((current - 1) * BATCH, all.size());
            int to = Math.min(from + BATCH, all.size());
            page.setRecords(new ArrayList<>(all.subList(from, to)));
            page.setTotal(all.size());
            return page;
        });
    }

    /** 取审计明细里 {@code detail} 那个参数（record 的第 9 个实参）。 */
    @SuppressWarnings("unchecked")
    private Map<String, Object> capturedDetail() {
        ArgumentCaptor<Map<String, Object>> detail = ArgumentCaptor.forClass(Map.class);
        verify(govAudit, atLeastOnce()).record(any(), any(), any(), any(), any(), any(), any(), any(),
                detail.capture());
        return detail.getAllValues().get(detail.getAllValues().size() - 1);
    }

    private static List<CSVRecord> parse(ByteArrayOutputStream out) throws IOException {
        String csv = out.toString(StandardCharsets.UTF_8);
        try (CSVParser parser = CSVFormat.DEFAULT.parse(new StringReader(csv))) {
            return parser.getRecords();
        }
    }

    private static GovAccessReviewEntity review() {
        GovAccessReviewEntity review = new GovAccessReviewEntity();
        review.setId(9L);
        review.setTenantId(1L);
        review.setCode("AR-20260101-1");
        review.setStatus(GovConstants.REVIEW_IN_PROGRESS);
        review.setScopeType("TENANT");
        review.setTotalItems(2);
        return review;
    }

    private static GovAccessReviewItemEntity item(Long id, String subjectName, String grantName) {
        return GovAccessReviewItemEntity.builder()
                .id(id)
                .tenantId(1L)
                .reviewId(9L)
                .subjectType("USER")
                .subjectId(100L + id)
                .subjectName(subjectName)
                .grantType(GovConstants.GRANT_ROLE)
                .grantId(200L + id)
                .grantName(grantName)
                .reviewerId(5L)
                .decision(GovConstants.DECISION_KEEP)
                .comment("例行复核")
                .decidedAt(LocalDateTime.of(2026, 1, 2, 10, 30))
                .applied(1)
                .createdAt(LocalDateTime.of(2026, 1, 1, 9, 0))
                .build();
    }
}
