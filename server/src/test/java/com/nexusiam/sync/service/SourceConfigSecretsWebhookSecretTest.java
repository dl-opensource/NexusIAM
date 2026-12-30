package com.nexusiam.sync.service;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.Wrapper;
import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.crypto.DataCryptoService.MasterKeyRepository;
import com.nexusiam.crypto.KeyProvider;
import com.nexusiam.crypto.MasterKeyEntity;
import com.nexusiam.crypto.MasterKeyMapper;
import com.nexusiam.session.impl.RedisLockSupport;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * {@code webhook_secret} 的加密↔解密往返，以及「掩码不是密钥」这条边界。
 *
 * <p>用<b>真</b>的 {@link DataCryptoService}（真 KEK + 真 DEK + 真 GCM）而不是 mock 掉 encrypt/decrypt：
 * mock 出来的往返恒成立，证明不了列宽 128 能容纳密文、也证明不了回调线程在没有租户上下文时能解密。
 * 这两点是入站验签能否工作的前提——密文被 MySQL 截断后永远解不开，
 * 而 {@code DataCryptoService.encrypt()} 那个无参重载会调 {@code effectiveTenantId()} 并在无上下文时抛。</p>
 *
 * <p>密钥仓储用<b>真</b>的 {@link MasterKeyRepository} 配一张内存里的 {@code nxi_master_key}：
 * 它的 {@code findActive}/{@code findByKeyId} 是包级可见的，本测试在 {@code sync.service} 包里
 * 无法 stub；而 KEK 包裹/解封 DEK 正是「换进程后能否解密」的关键环节，
 * 绕开它去 mock 记录即等于移除被验证的部分。落库与并发建 DEK 的语义仍归
 * {@code DataCryptoServiceDekCacheTest} 覆盖，这里只把 mapper 换成内存表。</p>
 */
class SourceConfigSecretsWebhookSecretTest {

    private static final long TENANT = 7L;
    private static final String ALG = KeyProvider.ALG_SM4;
    private static final String SECRET = "回调验签密钥-s3cr3t";

    private KeyProvider keyProvider;
    private MasterKeyMapper mapper;
    private RedisLockSupport lockSupport;
    /** 内存版 nxi_master_key：insert 追加、selectOne 按谓词筛，轮换就是改这张表。 */
    private List<MasterKeyEntity> keyTable;
    private SourceConfigSecrets secrets;

    /** LambdaQueryWrapper 会即时解析列名，脱离 Spring/MyBatis 时需手工初始化表元数据缓存。 */
    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, MasterKeyEntity.class);
    }

    @BeforeEach
    void setUp() {
        keyProvider = new KeyProvider();
        ReflectionTestUtils.setField(keyProvider, "configuredMasterKey", "unit-test-master-key");
        ReflectionTestUtils.setField(keyProvider, "keyFilePath", "target/never-used-kek.bin");
        ReflectionTestUtils.setField(keyProvider, "defaultAlgorithm", ALG);
        keyProvider.init();
        keyTable = new ArrayList<>();
        mapper = mock(MasterKeyMapper.class);
        when(mapper.insert(any(MasterKeyEntity.class))).thenAnswer(call -> {
            MasterKeyEntity row = call.getArgument(0);
            row.setId((long) keyTable.size() + 1);
            keyTable.add(row);
            return 1;
        });
        when(mapper.selectOne(any())).thenAnswer(call -> lookup(call.getArgument(0)));
        lockSupport = mock(RedisLockSupport.class);
        when(lockSupport.tryLock(anyString(), any(Duration.class))).thenReturn("unit-test-token");
        secrets = newSecrets();
        TenantContext.clear();
    }

    @AfterEach
    void tearDown() {
        // surefire 复用同一个 JVM，ThreadLocal 不清会污染后面的用例
        TenantContext.clear();
    }

    @Test
    @DisplayName("加密落库的值能原样解回来，且密文装得进 varchar(128)")
    void encryptThenDecryptReturnsTheOriginalSecret() {
        String stored = secrets.encryptWebhookSecret(TENANT, SECRET);

        assertThat(stored).startsWith("v1:").hasSizeLessThanOrEqualTo(128);
        assertThat(secrets.decryptWebhookSecret(stored)).isEqualTo(SECRET);
        assertThat(keyTable).hasSize(1);
        assertThat(stored).contains(keyTable.get(0).getKeyId());
    }

    @Test
    @DisplayName("解密不需要租户上下文：回调线程上 effectiveTenantId() 会抛，decrypt 仍按密文里的 keyId 取 DEK")
    void decryptWorksWithoutAnyTenantContext() {
        String stored = secrets.encryptWebhookSecret(TENANT, SECRET);
        assertThat(TenantContext.get()).isNull();

        assertThat(secrets.decryptWebhookSecret(stored)).isEqualTo(SECRET);
        assertThat(TenantContext.get()).as("解密不应同时向线程写入一个上下文").isNull();
    }

    @Test
    @DisplayName("掩码与空值一律返回 null：****** 是脱敏占位符，拿它当 HMAC key 会永远验不过")
    void maskAndBlankNeverBecomeAKey() {
        assertThat(secrets.decryptWebhookSecret(SourceConfigSecrets.MASK)).isNull();
        assertThat(secrets.decryptWebhookSecret("  " + SourceConfigSecrets.MASK + "  ")).isNull();
        assertThat(secrets.decryptWebhookSecret(null)).isNull();
        assertThat(secrets.decryptWebhookSecret("")).isNull();
        assertThat(secrets.decryptWebhookSecret("   ")).isNull();
    }

    @Test
    @DisplayName("历史上明文落库的行仍能用：decrypt 对非密文是空操作，与 decryptTree 同一口径")
    void legacyPlaintextRowsStillVerify() {
        assertThat(secrets.decryptWebhookSecret("legacy-plaintext-secret")).isEqualTo("legacy-plaintext-secret");
    }

    @Test
    @DisplayName("密文被截断（列宽不够/手工改坏）时抛 CRYPTO_ERROR，而不是返回一段看着像密钥的垃圾")
    void truncatedCiphertextFailsLoudly() {
        String stored = secrets.encryptWebhookSecret(TENANT, SECRET);

        assertThatThrownBy(() -> secrets.decryptWebhookSecret(stored.substring(0, stored.length() - 12)))
                .isInstanceOf(BizException.class);
    }

    @Test
    @DisplayName("DEK 轮换后旧密文仍解得开：解密按密文里的 keyId 取密钥，不看当前生效的那把")
    void keyRotationDoesNotBreakExistingCiphertext() {
        String old = secrets.encryptWebhookSecret(TENANT, SECRET);
        String oldKeyId = keyTable.get(0).getKeyId();
        // 轮换：旧密钥停用，新进程查不到 active 行就会建一把新的
        keyTable.get(0).setActive(0);
        // DEK 缓存是进程内的，另建一个实例模拟「轮换之后才起来的那个进程」
        SourceConfigSecrets afterRotation = newSecrets();

        String renewed = afterRotation.encryptWebhookSecret(TENANT, "轮换后的新密钥");

        assertThat(keyTable).hasSize(2);
        assertThat(renewed).contains(keyTable.get(1).getKeyId()).doesNotContain(oldKeyId);
        assertThat(secrets.decryptWebhookSecret(old)).isEqualTo(SECRET);
        assertThat(secrets.decryptWebhookSecret(renewed)).isEqualTo("轮换后的新密钥");
        assertThat(afterRotation.decryptWebhookSecret(old)).isEqualTo(SECRET);
    }

    // ============================== 内存密钥表 ==============================

    private SourceConfigSecrets newSecrets() {
        return new SourceConfigSecrets(new DataCryptoService(keyProvider,
                new MasterKeyRepository(keyProvider, mapper), lockSupport));
    }

    /**
     * 按捕获到的真谓词在内存表里筛一行。
     *
     * <p>{@code findByKeyId} 只带 keyId 一个条件，{@code findActive} 带 tenantId + algorithm + active=1
     * 并按 {@code version DESC, id ASC} 取第一条——与仓储里那两条查询逐字对齐。
     * 先渲染一次 SQL：绑定参数是在 {@code getSqlSegment()} 里物化的。</p>
     */
    private MasterKeyEntity lookup(Wrapper<MasterKeyEntity> raw) {
        // 绑定参数挂在 AbstractWrapper 上，基类 Wrapper 只暴露 getSqlSegment()
        LambdaQueryWrapper<MasterKeyEntity> wrapper = (LambdaQueryWrapper<MasterKeyEntity>) raw;
        wrapper.getSqlSegment();
        Collection<Object> bound = wrapper.getParamNameValuePairs().values();
        for (MasterKeyEntity row : keyTable) {
            if (bound.contains(row.getKeyId())) {
                return row;
            }
        }
        return keyTable.stream()
                .filter(row -> bound.contains(row.getTenantId())
                        && bound.contains(row.getAlgorithm())
                        && Integer.valueOf(1).equals(row.getActive()))
                .min(activeOrder())
                .orElse(null);
    }

    /** 与仓储里 {@code orderByDesc(version).orderByAsc(id)} 同一个排序。 */
    private static Comparator<MasterKeyEntity> activeOrder() {
        return Comparator.comparing(MasterKeyEntity::getVersion, Comparator.reverseOrder())
                .thenComparing(MasterKeyEntity::getId);
    }
}
