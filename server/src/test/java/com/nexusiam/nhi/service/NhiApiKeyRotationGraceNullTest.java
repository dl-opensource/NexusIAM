package com.nexusiam.nhi.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.nhi.entity.NhiApiKeyEntity;
import com.nexusiam.nhi.mapper.NhiAgentMapper;
import com.nexusiam.nhi.mapper.NhiApiKeyMapper;
import com.nexusiam.nhi.mapper.NhiApiKeyUsageMapper;
import com.nexusiam.nhi.mapper.NhiServiceAccountMapper;
import com.nexusiam.nhi.support.NhiConstants;
import com.nexusiam.nhi.support.NhiRateLimiter;
import com.nexusiam.nhi.vo.ApiKeyIssuedVO;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 轮换宽限期为 0 时，{@code rotation_grace_until} 必须真的被写成 NULL。
 *
 * <p>全局 {@code update-strategy: not_null} 会把实体上为 null 的字段整列从 SET 子句里剔掉，
 * 于是 {@code setRotationGraceUntil(null)} + {@code updateById} 不产生任何变更：
 * 上一次轮换留下的截止时间仍在库里，{@code selectByPreviousSecretHash} 继续按它反查，
 * {@code secretMatches} 继续接受本次已换掉的旧机密，「立即失效」选项不生效 ——
 * 而管理员正是在怀疑旧 Key 泄露时才选它。</p>
 *
 * <p>断言读包装器的 SET 子句（还原成「列名 → 实参」）：要验证的是这一列被写成 NULL，
 * 而不是实体上有个 null 字段。</p>
 */
class NhiApiKeyRotationGraceNullTest {

    private static final Long TENANT = 7L;
    private static final Long KEY_PK = 500L;
    private static final String KEY_ID = "nxi_ak_abcdef123456";
    private static final String OLD_HASH = "old-secret-hash";

    private static final Pattern ASSIGNMENT =
            Pattern.compile("(\\w+)\\s*=\\s*#\\{ew\\.paramNameValuePairs\\.(\\w+)}");

    private NhiApiKeyMapper apiKeyMapper;
    private NhiApiKeyService service;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, NhiApiKeyEntity.class);
    }

    @BeforeEach
    void setUp() {
        apiKeyMapper = mock(NhiApiKeyMapper.class);
        service = new NhiApiKeyService(apiKeyMapper, mock(NhiApiKeyUsageMapper.class),
                mock(NhiServiceAccountMapper.class), mock(NhiAgentMapper.class),
                mock(NhiPrincipalAssembler.class), mock(NhiRateLimiter.class),
                mock(NhiUsageRecorder.class), mock(AuditService.class), mock(IdentityEventPublisher.class));
    }

    @Test
    @DisplayName("graceDays=0：SET 子句里必须出现 rotation_grace_until=NULL，把上一次轮换的截止时间清掉")
    void zeroGracePersistsANull() {
        when(apiKeyMapper.selectById(KEY_PK)).thenReturn(keyWithStaleGrace());

        service.rotate(TENANT, KEY_PK, 0, "旧 Key 疑似泄露", "ops");

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("rotation_grace_until"),
                "not_null 策略下实体上的 null 会被整列剔掉，必须显式 SET，实际 SET=" + sets);
        assertNull(sets.get("rotation_grace_until"), "这一列必须被写成 NULL，否则旧机密在旧截止时间内继续可用");
    }

    @Test
    @DisplayName("graceDays=0：返回值与实体上的宽限期都是空，旧摘要仍留作审计证据")
    void zeroGraceLeavesNoDeadlineOnTheEntity() {
        NhiApiKeyEntity key = keyWithStaleGrace();
        when(apiKeyMapper.selectById(KEY_PK)).thenReturn(key);

        ApiKeyIssuedVO vo = service.rotate(TENANT, KEY_PK, 0, "旧 Key 疑似泄露", "ops");

        assertNull(vo.getRotationGraceUntil());
        assertNull(key.getRotationGraceUntil());
        assertEquals(OLD_HASH, key.getPreviousSecretHash());
        assertNotEquals(OLD_HASH, key.getSecretHash(), "新机密必须真的换掉");
    }

    @Test
    @DisplayName("graceDays>0：截止时间由实体携带，包装器不再重复 SET 同一列")
    void positiveGraceIsCarriedByTheEntity() {
        when(apiKeyMapper.selectById(KEY_PK)).thenReturn(keyWithStaleGrace());

        ApiKeyIssuedVO vo = service.rotate(TENANT, KEY_PK, 5, "计划内轮换", "ops");

        assertFalse(capturedSets().containsKey("rotation_grace_until"),
                "实体已经带着新截止时间，再 SET 一次同一列会生成两条赋值");
        assertTrue(vo.getRotationGraceUntil().isAfter(LocalDateTime.now().plusDays(4)));
        assertTrue(vo.getRotationGraceUntil().isBefore(LocalDateTime.now().plusDays(6)));
    }

    @Test
    @DisplayName("不传 graceDays：走默认 7 天宽限期，同样由实体携带")
    void defaultGraceStillApplies() {
        when(apiKeyMapper.selectById(KEY_PK)).thenReturn(keyWithStaleGrace());

        ApiKeyIssuedVO vo = service.rotate(TENANT, KEY_PK, null, "计划内轮换", "ops");

        assertFalse(capturedSets().containsKey("rotation_grace_until"));
        assertTrue(vo.getRotationGraceUntil().isAfter(LocalDateTime.now().plusDays(6)));
    }

    @Test
    @DisplayName("吊销：两列旧机密残留也显式清空，库里的状态与「已吊销」一致")
    void revokeClearsTheGraceColumnsExplicitly() {
        when(apiKeyMapper.selectById(KEY_PK)).thenReturn(keyWithStaleGrace());

        service.revoke(TENANT, KEY_PK, "离职回收", "ops");

        Map<String, Object> sets = capturedSets();
        assertTrue(sets.containsKey("previous_secret_hash"));
        assertNull(sets.get("previous_secret_hash"));
        assertTrue(sets.containsKey("rotation_grace_until"));
        assertNull(sets.get("rotation_grace_until"));
    }

    // ============================== 桩与断言辅助 ==============================

    /** 上一次轮换留了 7 天宽限期，这次要把它清掉。 */
    private static NhiApiKeyEntity keyWithStaleGrace() {
        NhiApiKeyEntity key = new NhiApiKeyEntity();
        key.setId(KEY_PK);
        key.setTenantId(TENANT);
        key.setKeyId(KEY_ID);
        key.setName("CI 部署密钥");
        key.setStatus(NhiConstants.STATUS_ACTIVE);
        key.setAlgorithm(NhiConstants.ALG_SHA256);
        key.setSecretHash(OLD_HASH);
        key.setSecretPrefix(KEY_ID);
        key.setPreviousSecretHash("hash-before-previous-rotation");
        key.setRotationGraceUntil(LocalDateTime.now().plusDays(3));
        key.setOwnerType(NhiConstants.OWNER_TYPE_SERVICE_ACCOUNT);
        key.setOwnerId(9L);
        return key;
    }

    private Map<String, Object> capturedSets() {
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Wrapper<NhiApiKeyEntity>> captor = ArgumentCaptor.forClass(Wrapper.class);
        verify(apiKeyMapper).update(any(NhiApiKeyEntity.class), captor.capture());
        Wrapper<NhiApiKeyEntity> captured = captor.getValue();
        assertTrue(captured instanceof LambdaUpdateWrapper,
                "写 NULL 必须走显式 SET 的包装器：实体更新在 not_null 策略下做不到");
        @SuppressWarnings("unchecked")
        LambdaUpdateWrapper<NhiApiKeyEntity> wrapper = (LambdaUpdateWrapper<NhiApiKeyEntity>) captured;
        Map<String, Object> result = new LinkedHashMap<>();
        String clause = wrapper.getSqlSet();
        for (Matcher matcher = ASSIGNMENT.matcher(clause == null ? "" : clause); matcher.find(); ) {
            result.put(matcher.group(1), wrapper.getParamNameValuePairs().get(matcher.group(2)));
        }
        return result;
    }
}