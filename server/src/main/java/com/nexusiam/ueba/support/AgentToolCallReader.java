package com.nexusiam.ueba.support;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.nhi.entity.NhiAgentCallLogEntity;
import com.nexusiam.nhi.mapper.NhiAgentCallLogMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * Agent 工具调用读取器。
 *
 * <p><b>工具调用不与其他行为一起从审计表读。</b>审计链（{@code nxi_audit_log}）是合规证据，
 * 每租户一把 {@code ReentrantLock} 加一次 {@code SELECT MAX(seq_no)}，写入需要排队；
 * 而 Agent 工具调用是机器身份最高频的路径（一次任务里成百上千次）。
 * 按写入纪律，<b>放行的调用只进明细表 {@code nxi_agent_call_log}，只有被拒绝的才进审计链</b>。
 * 因此「该 Agent 平时用哪些工具、各用多少次」<b>只存在于明细表里</b>，
 * 按事件类型查审计表会恒读到空集，使工具使用基线与「Agent 行为异常」检测静默失效。</p>
 *
 * <p>明细表是 append-only 的，没有删除标记，只有保留期清理任务在删行，
 * 所以这里的查询不需要额外过滤软删除。</p>
 *
 * <p>截断语义与 {@link AuditHistoryReader} 一致：超上限即标记截断，
 * 使调用方能把「本轮读取的不是全部」这一状态传递到检测结果里，
 * 否则一次不完整的扫描会给出「一切正常」的错误结论。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AgentToolCallReader {

    private final NhiAgentCallLogMapper callLogMapper;

    /** 一次工具调用的最小事实集：只带基线与检测真正要用的字段，不带参数与返回值。 */
    public record ToolCall(Long agentId, String agentName, String toolName,
                           LocalDateTime calledAt, String ip, String traceId) {
    }

    /** 一次工具调用回溯的结果。 */
    public record ScanResult(List<ToolCall> calls, boolean truncated) {

        public int size() {
            return calls.size();
        }

        public boolean isEmpty() {
            return calls.isEmpty();
        }
    }

    /**
     * 回溯某租户在某窗口内的工具调用。
     *
     * @param tenantId   租户，必须显式给出
     * @param from       窗口起点，含
     * @param to         窗口终点，不含
     * @param maxRecords 本次最多返回条数，超出即截断
     */
    public ScanResult scan(long tenantId, LocalDateTime from, LocalDateTime to, int maxRecords) {
        int cap = Math.max(1, maxRecords);
        List<NhiAgentCallLogEntity> rows;
        try {
            rows = callLogMapper.selectList(new LambdaQueryWrapper<NhiAgentCallLogEntity>()
                    .eq(NhiAgentCallLogEntity::getTenantId, tenantId)
                    .ge(NhiAgentCallLogEntity::getCreatedAt, from)
                    .lt(NhiAgentCallLogEntity::getCreatedAt, to)
                    .orderByDesc(NhiAgentCallLogEntity::getCreatedAt)
                    .orderByDesc(NhiAgentCallLogEntity::getId)
                    .last("LIMIT " + (cap + 1)));
        } catch (RuntimeException e) {
            // 明细表读不出来时不能把整轮基线重建带崩：返回空切片并留痕，
            // 上层会按「窗口内没有记录」如实写出结论，而不是抛出无法解释的 SQL 错误
            log.warn("读取 Agent 工具调用流水失败 tenant={} err={}", tenantId, e.getMessage());
            return new ScanResult(List.of(), false);
        }
        if (rows == null || rows.isEmpty()) {
            return new ScanResult(List.of(), false);
        }
        boolean truncated = rows.size() > cap;
        List<ToolCall> calls = new ArrayList<>(Math.min(rows.size(), cap));
        for (NhiAgentCallLogEntity row : rows) {
            if (calls.size() >= cap) {
                break;
            }
            if (row == null || row.getAgentId() == null) {
                continue;
            }
            calls.add(new ToolCall(row.getAgentId(), row.getAgentName(), row.getToolName(),
                    row.getCreatedAt(), row.getIp(), row.getTraceId()));
        }
        return new ScanResult(calls, truncated);
    }
}
