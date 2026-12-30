package com.nexusiam.nhi.service;

import com.nexusiam.nhi.entity.NhiApiKeyEntity;
import com.nexusiam.nhi.mapper.NhiApiKeyMapper;
import com.nexusiam.nhi.mapper.NhiApiKeyUsageMapper;
import com.nexusiam.nhi.support.NhiConstants;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.time.LocalDateTime;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * 清理节流状态之前，攒下的次数必须先落库。
 *
 * <p>{@code touchThrottled} 把一分钟窗口内的调用累积为一个增量，等下一次窗口外的调用再一次性
 * {@code use_count = use_count + ?}。而 {@code purgeThrottleState} 每 5 分钟把「超过两个窗口
 * 未再出现」的 Key 从两张 Map 里移除。先 remove 再丢弃增量会使那一段调用次数永久丢失：
 * 一把 Key 累积了 500 次、随后 130 秒没有流量，清理任务执行后这 500 次无法补回，
 * 与本类「不丢次数」的约束直接矛盾。用量是计费与限流审计的依据，丢失的是证据。</p>
 *
 * <p>补写只增加 {@code use_count}，不修改 {@code last_used_at}/{@code last_used_ip}：
 * 那把 Key 已长时间未被调用，把「最后使用」改为当前时间、把 IP 置为 null 都是不实数据。</p>
 *
 * <p>这条任务刻意不加分布式锁：清理的是本进程内存里的 Map，每个副本都必须清理自己那一份。</p>
 */
class NhiUsageRecorderPurgeFlushTest {

    private static final Long KEY_PK = 500L;
    private static final Long OTHER_KEY_PK = 501L;
    private static final String IP = "10.0.0.8";

    private NhiApiKeyMapper apiKeyMapper;
    private NhiUsageRecorder recorder;

    @BeforeEach
    void setUp() {
        apiKeyMapper = mock(NhiApiKeyMapper.class);
        recorder = new NhiUsageRecorder(mock(NhiApiKeyUsageMapper.class), apiKeyMapper);
    }

    @Test
    @DisplayName("陈旧条目被移除之前，窗口里累积的增量先补写进 use_count")
    void staleEntryIsFlushedBeforeEviction() throws Exception {
        recordCall(KEY_PK);
        recordCall(KEY_PK);
        recordCall(KEY_PK);
        // 首次调用已经回写过 1 次，后两次攒在 pendingDelta 里
        verify(apiKeyMapper).touchUsage(eq(KEY_PK), any(LocalDateTime.class), eq(IP), eq(1L));
        assertEquals(2L, pendingDelta().get(KEY_PK));

        ageLastTouch(KEY_PK, 130_000L);

        recorder.purgeThrottleState();

        verify(apiKeyMapper).addUsageCount(eq(KEY_PK), any(LocalDateTime.class), eq(2L));
        assertFalse(lastTouchAt().containsKey(KEY_PK), "条目应当已被移除");
        assertFalse(pendingDelta().containsKey(KEY_PK), "增量已经落库，不该再留在内存里");
    }

    @Test
    @DisplayName("补写只加次数：不刷 last_used_at，也不把 last_used_ip 抹成 null")
    void flushDoesNotFakeLastUsed() throws Exception {
        recordCall(KEY_PK);
        recordCall(KEY_PK);
        ageLastTouch(KEY_PK, 130_000L);

        recorder.purgeThrottleState();

        verify(apiKeyMapper).addUsageCount(eq(KEY_PK), any(LocalDateTime.class), eq(1L));
        verify(apiKeyMapper, times(1)).touchUsage(anyLong(), any(LocalDateTime.class), anyString(), anyLong());
    }

    @Test
    @DisplayName("还在窗口内的 Key 不动：增量留给下一次正常回写，清理任务不该提前刷它")
    void freshEntryIsLeftAlone() throws Exception {
        recordCall(KEY_PK);
        recordCall(KEY_PK);

        recorder.purgeThrottleState();

        verify(apiKeyMapper, never()).addUsageCount(anyLong(), any(LocalDateTime.class), anyLong());
        assertTrue(lastTouchAt().containsKey(KEY_PK));
        assertEquals(1L, pendingDelta().get(KEY_PK));
    }

    @Test
    @DisplayName("多把 Key 各自补写各自的增量，互不混淆")
    void eachKeyFlushesItsOwnDelta() throws Exception {
        recordCall(KEY_PK);
        recordCall(KEY_PK);
        recordCall(KEY_PK);
        recordCall(OTHER_KEY_PK);
        recordCall(OTHER_KEY_PK);
        recordCall(OTHER_KEY_PK);
        recordCall(OTHER_KEY_PK);
        ageLastTouch(KEY_PK, 130_000L);
        ageLastTouch(OTHER_KEY_PK, 130_000L);

        recorder.purgeThrottleState();

        verify(apiKeyMapper).addUsageCount(eq(KEY_PK), any(LocalDateTime.class), eq(2L));
        verify(apiKeyMapper).addUsageCount(eq(OTHER_KEY_PK), any(LocalDateTime.class), eq(3L));
        assertTrue(pendingDelta().isEmpty());
    }

    @Test
    @DisplayName("条目数超过上限的整表重置同样先补写：安全阀不是丢数据的借口")
    void overflowResetFlushesBeforeClearing() throws Exception {
        recordCall(KEY_PK);
        recordCall(KEY_PK);
        recordCall(OTHER_KEY_PK);
        recordCall(OTHER_KEY_PK);
        recordCall(OTHER_KEY_PK);
        // 填满到上限之上，且全部新鲜，让走的是「整表重置」而不是逐条陈旧清理
        long now = System.currentTimeMillis();
        for (long i = 0; i <= maxTrackedKeys(); i++) {
            lastTouchAt().put(10_000L + i, now);
        }

        recorder.purgeThrottleState();

        verify(apiKeyMapper).addUsageCount(eq(KEY_PK), any(LocalDateTime.class), eq(1L));
        verify(apiKeyMapper).addUsageCount(eq(OTHER_KEY_PK), any(LocalDateTime.class), eq(2L));
        assertTrue(lastTouchAt().isEmpty());
        assertTrue(pendingDelta().isEmpty());
    }

    @Test
    @DisplayName("补写失败只留痕，不影响其余 Key 的清理")
    void flushFailureDoesNotStopThePurge() throws Exception {
        recordCall(KEY_PK);
        recordCall(KEY_PK);
        recordCall(OTHER_KEY_PK);
        recordCall(OTHER_KEY_PK);
        ageLastTouch(KEY_PK, 130_000L);
        ageLastTouch(OTHER_KEY_PK, 130_000L);
        doThrow(new IllegalStateException("db down"))
                .when(apiKeyMapper).addUsageCount(eq(KEY_PK), any(LocalDateTime.class), anyLong());

        recorder.purgeThrottleState();

        verify(apiKeyMapper).addUsageCount(eq(OTHER_KEY_PK), any(LocalDateTime.class), eq(1L));
        assertTrue(lastTouchAt().isEmpty());
    }

    // ============================== 桩与反射辅助 ==============================

    /** 走真实入口攒状态，而不是手工往 Map 里塞数：要证明的正是这条链路产生的增量不会被丢掉。 */
    private void recordCall(Long apiKeyId) {
        NhiApiKeyEntity key = new NhiApiKeyEntity();
        key.setId(apiKeyId);
        key.setTenantId(7L);
        key.setKeyId("nxi_ak_abcdef123456");
        recorder.recordOutcome(key, NhiConstants.USAGE_ALLOW, 200, 12L,
                new NhiUsageRecorder.RequestInfo("GET", "/api/v1/orgs", IP, "JUnit"));
    }

    /** 把「最后一次回写」推回到两个窗口之前，模拟这把 Key 已经很久没有流量。 */
    private void ageLastTouch(Long apiKeyId, long millisAgo) throws Exception {
        lastTouchAt().put(apiKeyId, System.currentTimeMillis() - millisAgo);
    }

    @SuppressWarnings("unchecked")
    private Map<Long, Long> lastTouchAt() throws Exception {
        return (Map<Long, Long>) field("lastTouchAt").get(recorder);
    }

    @SuppressWarnings("unchecked")
    private Map<Long, Long> pendingDelta() throws Exception {
        return (Map<Long, Long>) field("pendingDelta").get(recorder);
    }

    private static int maxTrackedKeys() throws Exception {
        Field field = NhiUsageRecorder.class.getDeclaredField("MAX_TRACKED_KEYS");
        field.setAccessible(true);
        return (int) field.get(null);
    }

    private static Field field(String name) throws Exception {
        Field field = NhiUsageRecorder.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }
}