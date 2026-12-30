package com.nexusiam.ueba.service;

import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.ueba.entity.UebaBaselineEntity;
import com.nexusiam.ueba.mapper.UebaBaselineMapper;
import com.nexusiam.ueba.support.ActiveTenants;
import com.nexusiam.ueba.support.AgentToolCallReader;
import com.nexusiam.ueba.support.AuditHistoryReader;
import com.nexusiam.ueba.support.UebaConstants;
import com.nexusiam.ueba.support.UebaProperties;
import com.nexusiam.ueba.vo.BaselineRebuildVO;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 工具使用基线必须能从 Agent 调用流水中构建。
 *
 * <p>放行的工具调用按写入纪律只进明细表 {@code nxi_agent_call_log}，审计链里只有被拒绝的那些。
 * 若按事件类型到审计表查询 {@code agent.tool_call}，会恒读到空集：工具使用基线为空，
 * 检测每轮直接跳过。本用例固定「读明细表」这一数据源，防止改回审计表。</p>
 */
class BaselineServiceToolUsageTest {

    private static final long TENANT = 11L;
    private static final long AGENT = 7L;

    private final UebaBaselineMapper baselineMapper = mock(UebaBaselineMapper.class);
    private final AuditService auditService = mock(AuditService.class);
    private final AuditHistoryReader historyReader = mock(AuditHistoryReader.class);
    private final AgentToolCallReader toolCallReader = mock(AgentToolCallReader.class);
    private final UebaProperties properties = new UebaProperties();

    private final BaselineService service = new BaselineService(baselineMapper, auditService, historyReader,
            toolCallReader, mock(ActiveTenants.class), mock(IdentityEventPublisher.class), properties);

    @Test
    @DisplayName("工具调用来自调用流水：TOOL_USAGE 维度按工具名建桶，主体是 Agent")
    void toolUsageBaselineComesFromCallLog() {
        properties.setMinSamplesForBaseline(1);
        when(historyReader.scan(anyLong(), any(), any(), any(), any(), any(), anyInt()))
                .thenReturn(new AuditHistoryReader.ScanResult(List.of(), 0L, false));
        when(historyReader.newGeoCache()).thenReturn(new java.util.HashMap<>());
        when(toolCallReader.scan(anyLong(), any(), any(), anyInt()))
                .thenReturn(new AgentToolCallReader.ScanResult(List.of(
                        new AgentToolCallReader.ToolCall(AGENT, "订日程的 Agent", "calendar.lookup",
                                LocalDateTime.now().minusDays(2), "10.0.0.1", "trace-1"),
                        new AgentToolCallReader.ToolCall(AGENT, "订日程的 Agent", "calendar.lookup",
                                LocalDateTime.now().minusDays(1), "10.0.0.1", "trace-2"),
                        new AgentToolCallReader.ToolCall(AGENT, "订日程的 Agent", "calendar.lookup",
                                LocalDateTime.now(), "10.0.0.1", "trace-3")), false));

        List<UebaBaselineEntity> upserted = new ArrayList<>();
        when(baselineMapper.upsert(any())).thenAnswer(invocation -> {
            upserted.add(invocation.getArgument(0));
            return 1;
        });

        BaselineRebuildVO result = service.rebuildTenant(TENANT);

        assertThat(result.getBucketsWritten()).isPositive();
        assertThat(upserted).anySatisfy(row -> {
            assertThat(row.getSubjectType()).isEqualTo(UebaConstants.SUBJECT_AGENT);
            assertThat(row.getSubjectId()).isEqualTo(AGENT);
            assertThat(row.getDimension()).isEqualTo(UebaConstants.DIM_TOOL_USAGE);
            assertThat(row.getBucketKey()).isEqualTo("calendar.lookup");
            assertThat(row.getSampleCount()).isEqualTo(3);
        });
    }

    @Test
    @DisplayName("调用流水读不到时按空集处理，不让整轮基线重建失败")
    void emptyCallLogStillRebuilds() {
        when(historyReader.scan(anyLong(), any(), any(), any(), any(), any(), anyInt()))
                .thenReturn(new AuditHistoryReader.ScanResult(List.of(), 0L, false));
        when(historyReader.newGeoCache()).thenReturn(new java.util.HashMap<>());
        when(toolCallReader.scan(anyLong(), any(), any(), anyInt()))
                .thenReturn(new AgentToolCallReader.ScanResult(List.of(), false));

        BaselineRebuildVO result = service.rebuildTenant(TENANT);

        assertThat(result.getBucketsWritten()).isZero();
        assertThat(result.getCompletedAt()).isNotNull();
    }
}
