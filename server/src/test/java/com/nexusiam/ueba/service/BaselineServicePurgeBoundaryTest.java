package com.nexusiam.ueba.service;

import com.nexusiam.audit.AuditRecord;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.ueba.entity.UebaBaselineEntity;
import com.nexusiam.ueba.mapper.UebaBaselineMapper;
import com.nexusiam.ueba.support.ActiveTenants;
import com.nexusiam.ueba.support.AgentToolCallReader;
import com.nexusiam.ueba.support.AuditHistoryReader;
import com.nexusiam.ueba.support.UebaProperties;
import com.nexusiam.ueba.vo.BaselineRebuildVO;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 基线重建的「清理旧桶」不能把本次刚写入的桶一起删除。
 *
 * <p>{@code nxi_ueba_baseline.computed_at} 是 {@code DATETIME(0)}（整秒），而重建同时用它作为
 * 写入值与清理边界（{@code lt(computed_at, runAt)}）。边界带亚秒时，写入值被落库截断、
 * 边界仍是纳秒精度，同一次重建的清理语句即把刚写入的行判为「旧桶」删除，
 * 重建结束后基线表恒为空，新地点登录、非常规时段、工具使用这些以基线为前提的判定全部无法触发。</p>
 *
 * <p>断言方式：写入值与清理边界是同一个 {@code runAt} 局部变量，因此
 * 「写入行的 computed_at」与「VO 的 completedAt」都等于它。两者都必须是整秒，
 * 且彼此相等，这一条同时覆盖写入侧与边界侧。</p>
 */
class BaselineServicePurgeBoundaryTest {

    private static final long TENANT = 11L;
    private static final long USER = 3L;

    private final UebaBaselineMapper baselineMapper = mock(UebaBaselineMapper.class);
    private final AuditService auditService = mock(AuditService.class);
    private final AuditHistoryReader historyReader = mock(AuditHistoryReader.class);
    private final AgentToolCallReader toolCallReader = mock(AgentToolCallReader.class);
    private final UebaProperties properties = new UebaProperties();

    private final BaselineService service = new BaselineService(baselineMapper, auditService, historyReader,
            toolCallReader, mock(ActiveTenants.class), mock(IdentityEventPublisher.class), properties);

    @Test
    @DisplayName("写入时间戳与清理旧桶的边界必须同源同精度：刚写的基线不能被同一轮重建清掉")
    void purgeBoundaryEqualsWrittenTimestamp() {
        properties.setMinSamplesForBaseline(1);
        AuditRecord login = new AuditRecord();
        login.setEventType("login.success");
        login.setActorType("USER");
        login.setActorId(String.valueOf(USER));
        login.setResult("SUCCESS");
        login.setActorIp("10.0.0.1");
        login.setCreatedAt(LocalDateTime.now().minusHours(1));

        when(historyReader.scan(anyLong(), any(), any(), any(), any(), any(), anyInt()))
                .thenReturn(new AuditHistoryReader.ScanResult(List.of(login), 1L, false));
        when(historyReader.newGeoCache()).thenReturn(new HashMap<>());
        when(toolCallReader.scan(anyLong(), any(), any(), anyInt()))
                .thenReturn(new AgentToolCallReader.ScanResult(List.of(), false));

        List<UebaBaselineEntity> upserted = new ArrayList<>();
        when(baselineMapper.upsert(any())).thenAnswer(invocation -> {
            upserted.add(invocation.getArgument(0));
            return 1;
        });
        when(baselineMapper.delete(any())).thenReturn(0);

        BaselineRebuildVO result = service.rebuildTenant(TENANT);

        assertThat(upserted).isNotEmpty();
        // 落库列是整秒精度：写入侧与边界侧都必须先截到秒，两者才可能恒等
        assertThat(result.getCompletedAt().getNano()).isZero();
        assertThat(upserted).allSatisfy(row -> {
            assertThat(row.getComputedAt().getNano()).isZero();
            assertThat(row.getComputedAt()).isEqualTo(result.getCompletedAt());
        });
    }
}
