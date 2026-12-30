package com.nexusiam.crypto;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.crypto.DataCryptoService.MasterKeyRecord;
import com.nexusiam.crypto.DataCryptoService.MasterKeyRepository;
import com.nexusiam.session.impl.RedisLockSupport;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 租户 DEK 的缓存一致性与「首次创建」的并发串行化。
 *
 * <p>缓存必须整条记录一起缓存。若只缓存 {@code SecretKey} 而 keyId 每次现查，两次查询之间
 * 生效密钥一旦换过（轮换、或并发创建出第二把 active=1），密文就成了「A 的密钥 + B 的 keyId」：
 * 解密按 keyId 取到 B，GCM 认证标签失败，该行字段永久不可读，且写入时不报错。因此断言
 * <b>命中后 keyId 与密钥来自同一条记录</b>，且第二次加密不再查库。</p>
 *
 * <p>并发创建用真锁 + 真密钥跑多线程：无锁创建会留下多把 active=1 的 DEK，此后
 * {@code findActive} 的 {@code LIMIT 1} 命中哪把取决于排序，同一租户的字段会用不同密钥加密。
 * 判据是 create 只发生一次且所有密文共用同一个 keyId，而不是没抛异常。</p>
 */
class DataCryptoServiceDekCacheTest {

    private static final long TENANT = 7L;
    private static final long OTHER_TENANT = 8L;
    private static final String ALG = KeyProvider.ALG_SM4;
    private static final Duration LOCK_TTL = Duration.ofSeconds(30);

    private KeyProvider keyProvider;
    private MasterKeyRepository repository;
    private RedisLockSupport lockSupport;
    private DataCryptoService service;
    private ExecutorService pool;

    @BeforeEach
    void setUp() {
        keyProvider = new KeyProvider();
        ReflectionTestUtils.setField(keyProvider, "configuredMasterKey", "unit-test-master-key");
        ReflectionTestUtils.setField(keyProvider, "keyFilePath", "target/never-used-kek.bin");
        ReflectionTestUtils.setField(keyProvider, "defaultAlgorithm", ALG);
        keyProvider.init();
        repository = mock(MasterKeyRepository.class);
        lockSupport = mock(RedisLockSupport.class);
        service = new DataCryptoService(keyProvider, repository, lockSupport);
    }

    @AfterEach
    void tearDown() {
        if (pool != null) {
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("缓存命中：keyId 与密钥同源于那条记录，第二次加密不再查库")
    void cacheHitNeverPairsTheCachedKeyWithAForeignKeyId() {
        MasterKeyRecord first = record("dek-7-sm4-AAAAAAAA");
        MasterKeyRecord second = record("dek-7-sm4-BBBBBBBB");
        when(repository.findActive(TENANT, ALG)).thenReturn(first, second);
        when(repository.findByKeyId(first.keyId())).thenReturn(first);
        when(repository.findByKeyId(second.keyId())).thenReturn(second);

        String firstCipher = service.encrypt(TENANT, "口令哈希");
        String secondCipher = service.encrypt(TENANT, "口令哈希");

        assertThat(keyIdOf(firstCipher)).isEqualTo(first.keyId());
        assertThat(keyIdOf(secondCipher))
                .as("命中缓存却换了 keyId，就是「A 的密钥 + B 的 keyId」，这一行以后永远解不开")
                .isEqualTo(first.keyId());
        assertThat(service.decrypt(firstCipher)).isEqualTo("口令哈希");
        assertThat(service.decrypt(secondCipher)).isEqualTo("口令哈希");
        verify(repository, times(1)).findActive(anyLong(), anyString());
        verify(repository, never()).create(anyLong(), anyString(), anyString(), any());
    }

    @Test
    @DisplayName("按 keyId 解密历史密钥只写 keyId 缓存：后续加密仍用生效密钥")
    void decryptingAHistoricKeyDoesNotPoisonTheActiveCache() throws Exception {
        MasterKeyRecord active = record("dek-7-sm4-ACTIVE01");
        MasterKeyRecord historic = record("dek-7-sm4-HISTORY1");
        when(repository.findActive(TENANT, ALG)).thenReturn(active);
        when(repository.findByKeyId(historic.keyId())).thenReturn(historic);
        String old = seal(historic.secretKey(), historic.keyId(), "存量字段");

        assertThat(service.decrypt(old)).isEqualTo("存量字段");
        String fresh = service.encrypt(TENANT, "新字段");

        assertThat(keyIdOf(fresh)).isEqualTo(active.keyId());
        assertThat(service.decrypt(fresh)).isEqualTo("新字段");
        verify(repository, times(1)).findByKeyId(historic.keyId());
    }

    @Test
    @DisplayName("缓存按 (租户, 算法) 分键：租户 8 的加密不会复用租户 7 的 DEK")
    void theCacheIsScopedPerTenantAndAlgorithm() {
        MasterKeyRecord mine = record("dek-7-sm4-AAAAAAAA");
        MasterKeyRecord theirs = new MasterKeyRecord("dek-8-sm4-CCCCCCCC", ALG,
                keyProvider.generateDek(ALG), OTHER_TENANT);
        when(repository.findActive(TENANT, ALG)).thenReturn(mine);
        when(repository.findActive(OTHER_TENANT, ALG)).thenReturn(theirs);
        when(repository.findByKeyId(mine.keyId())).thenReturn(mine);
        when(repository.findByKeyId(theirs.keyId())).thenReturn(theirs);

        String mineCipher = service.encrypt(TENANT, "租户七");
        String theirsCipher = service.encrypt(OTHER_TENANT, "租户八");

        assertThat(keyIdOf(mineCipher)).isEqualTo(mine.keyId());
        assertThat(keyIdOf(theirsCipher)).isEqualTo(theirs.keyId());
        assertThat(service.decrypt(theirsCipher)).isEqualTo("租户八");
    }

    @Test
    @DisplayName("八个线程同时首次加密：只创建一把 DEK，所有密文共用同一个 keyId 且均可解密")
    void concurrentFirstUseCreatesExactlyOneActiveDek() throws Exception {
        ReentrantLock gate = new ReentrantLock();
        when(lockSupport.tryLock(anyString(), any(Duration.class))).thenAnswer(call ->
                gate.tryLock(5, TimeUnit.SECONDS) ? UUID.randomUUID().toString() : null);
        doAnswer(call -> {
            gate.unlock();
            return null;
        }).when(lockSupport).unlock(anyString(), anyString());

        AtomicReference<MasterKeyRecord> table = new AtomicReference<>();
        AtomicInteger creates = new AtomicInteger();
        when(repository.findActive(anyLong(), anyString())).thenAnswer(call -> table.get());
        when(repository.create(anyLong(), anyString(), anyString(), any(SecretKey.class))).thenAnswer(call -> {
            // 放大创建窗口：无锁实现会在这段时间内使每个线程各创建一把
            Thread.sleep(20L);
            creates.incrementAndGet();
            MasterKeyRecord created = new MasterKeyRecord(call.getArgument(1), call.getArgument(2),
                    call.getArgument(3), call.getArgument(0));
            table.set(created);
            return created;
        });

        int threads = 8;
        pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<String>> futures = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            int index = i;
            futures.add(pool.submit(() -> {
                start.await();
                return service.encrypt(TENANT, "并发字段-" + index);
            }));
        }
        start.countDown();

        List<String> ciphertexts = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            ciphertexts.add(futures.get(i).get(20, TimeUnit.SECONDS));
        }

        assertThat(creates.get()).as("多把 active=1 的 DEK 会让此后加密用哪把全看查询顺序").isEqualTo(1);
        assertThat(ciphertexts).hasSize(threads);
        assertThat(ciphertexts).allSatisfy(cipher -> assertThat(keyIdOf(cipher)).isEqualTo(table.get().keyId()));
        for (int i = 0; i < threads; i++) {
            assertThat(service.decrypt(ciphertexts.get(i))).isEqualTo("并发字段-" + i);
        }
        verify(repository, times(1)).create(eq(TENANT), anyString(), eq(ALG), any(SecretKey.class));
        verify(lockSupport, atLeastOnce()).tryLock(eq("crypto:dek:" + TENANT + ":" + ALG), eq(LOCK_TTL));
    }

    @Test
    @DisplayName("等锁期间其它实例已创建：取得锁后重查并复用，不重复创建")
    void theKeyCreatedByAnotherNodeWhileWaitingIsReused() {
        MasterKeyRecord theirs = record("dek-7-sm4-FROMPEER");
        when(lockSupport.tryLock(anyString(), any(Duration.class))).thenReturn(null, "token-2");
        // 三次 findActive 依次为：resolveDek 入口查询、取锁失败后再查、取得锁后双重检查
        when(repository.findActive(TENANT, ALG)).thenReturn(null, null, theirs);
        when(repository.findByKeyId(theirs.keyId())).thenReturn(theirs);

        String cipher = service.encrypt(TENANT, "别的实例刚建好");

        assertThat(keyIdOf(cipher)).isEqualTo(theirs.keyId());
        assertThat(service.decrypt(cipher)).isEqualTo("别的实例刚建好");
        verify(repository, never()).create(anyLong(), anyString(), anyString(), any());
        verify(lockSupport).unlock("crypto:dek:" + TENANT + ":" + ALG, "token-2");
    }

    @Test
    @DisplayName("锁一直拿不到（Redis 不可用）：报错退出，不退化成无锁创建")
    void anUnavailableLockNeverFallsBackToUnlockedCreation() {
        when(lockSupport.tryLock(anyString(), any(Duration.class))).thenReturn(null);
        when(repository.findActive(TENANT, ALG)).thenReturn(null);

        BizException ex = assertThrows(BizException.class, () -> service.encrypt(TENANT, "锁不可用"));

        assertThat(ex.getCode()).isEqualTo(ErrorCode.CRYPTO_ERROR.getCode());
        assertThat(ex.getMessage()).contains("拒绝无锁创建");
        verify(repository, never()).create(anyLong(), anyString(), anyString(), any());
        verify(lockSupport, times(3)).tryLock(eq("crypto:dek:" + TENANT + ":" + ALG), eq(LOCK_TTL));
        verify(lockSupport, never()).unlock(anyString(), anyString());
    }

    // ============================== 桩与断言辅助 ==============================

    private MasterKeyRecord record(String keyId) {
        return new MasterKeyRecord(keyId, ALG, keyProvider.generateDek(ALG), TENANT);
    }

    private static String keyIdOf(String ciphertext) {
        return ciphertext.split(":")[2];
    }

    /** 按密文格式手工封一段，用来模拟「库里已有的、用另一把密钥加密的」存量字段。 */
    private static String seal(SecretKey key, String keyId, String plaintext) throws Exception {
        byte[] iv = CodecUtils.randomBytes(12);
        Cipher cipher = Cipher.getInstance(ALG + "/GCM/NoPadding", BouncyCastleProvider.PROVIDER_NAME);
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        byte[] body = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        ByteBuffer buffer = ByteBuffer.allocate(iv.length + body.length).put(iv).put(body);
        return "v1:" + ALG + ":" + keyId + ":" + CodecUtils.base64Encode(buffer.array());
    }
}