package com.nexusiam.identity;

import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.event.IdentityEvent;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.crypto.PasswordHasher;
import com.nexusiam.identity.entity.CredentialEntity;
import com.nexusiam.identity.entity.PasswordHistoryEntity;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.CredentialMapper;
import com.nexusiam.identity.mapper.PasswordHistoryMapper;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.service.PasswordPolicyService;
import com.nexusiam.identity.service.PasswordService;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 迁入外部平台存量口令哈希（{@code password_hash} / {@code password_algorithm} / {@code password_salt}）。
 *
 * <p>期望哈希值与 {@code PasswordHasherLegacyTest} 同源：由 Python hashlib / pbkdf2_hmac 独立计算，
 * 不由本平台实现生成。迁移的正确性标准是用户使用原口令可以登录，因此关键用例是<b>导入后 verifyPassword
 * 接受该口令</b>，该步骤使用真实 {@link PasswordHasher} 而非 mock。
 *
 * <p>另外固定三条绕开正常改密路径的取舍：不校验口令策略（迁入口令通常不满足现行复杂度）、
 * 不更新 password_changed_at 与过期时间（否则为全体迁入用户延长一个有效期）、
 * 不写密码历史（无法取得明文，写入对防复用无效）。</p>
 */
class PasswordServiceHashImportTest {

    private static final Long TENANT = 1L;
    private static final Long USER_ID = 42L;
    private static final String OPERATOR = "admin";

    /** 与 PasswordHasherLegacyTest 逐字相同的独立算出的固定值。 */
    private static final String PASSWORD = "Passw0rd!";
    private static final String USER_SALT = "usersalt42";
    private static final String LEGACY_PBKDF2_SALT = "a2V5Y2xvYWtzYWx0MTIzNA==";
    private static final String SHA256_SALTED =
            "969643a4cd95cb962b4e028680957ae1535ffbf479eceea2e49892af5854d8fa";
    private static final String LEGACY_PBKDF2_HASH =
            "d6TowAfWCHEBpGY7ZVOCbENIrjSaa+0hMJWk7yPHSMQXBccCklIRE2B/IjPokKw"
                    + "PcpoBmZi+baeGUYlkltjJAQ==";

    private CredentialMapper credentialMapper;
    private PasswordHistoryMapper historyMapper;
    private UserMapper userMapper;
    private PasswordPolicyService policyService;
    private IdentityEventPublisher eventPublisher;
    private AuditService auditService;
    private PasswordHasher realHasher;
    private PasswordService service;

    @BeforeAll
    static void initMybatisPlusTableInfo() {
        MapperBuilderAssistant assistant = new MapperBuilderAssistant(new MybatisConfiguration(), "");
        TableInfoHelper.initTableInfo(assistant, CredentialEntity.class);
        TableInfoHelper.initTableInfo(assistant, UserEntity.class);
        TableInfoHelper.initTableInfo(assistant, PasswordHistoryEntity.class);
    }

    @BeforeEach
    void setUp() {
        credentialMapper = mock(CredentialMapper.class);
        historyMapper = mock(PasswordHistoryMapper.class);
        userMapper = mock(UserMapper.class);
        policyService = mock(PasswordPolicyService.class);
        eventPublisher = mock(IdentityEventPublisher.class);
        auditService = mock(AuditService.class);
        realHasher = new PasswordHasher();
        service = new PasswordService(credentialMapper, historyMapper, userMapper, realHasher,
                policyService, auditService, eventPublisher);
        when(credentialMapper.selectOne(any())).thenReturn(null);
    }

    // ============================================================ 迁移后可正常登录

    @Test
    @DisplayName("迁入 pbkdf2-salt 哈希后，用户拿原口令能通过 verifyPassword，且被判定需要升级")
    void importedLegacyPbkdf2HashVerifiesWithTheOriginalPassword() {
        service.importHashedPassword(TENANT, USER_ID, PasswordHasher.ALG_PBKDF2_SALT,
                LEGACY_PBKDF2_HASH, LEGACY_PBKDF2_SALT, OPERATOR);

        CredentialEntity stored = capturedInsert();
        // 将落库行原样传回校验路径：该步骤是迁移成功的判定标准
        when(credentialMapper.selectOne(any())).thenReturn(stored);
        assertTrue(service.verifyPassword(TENANT, USER_ID, PASSWORD),
                "迁入的哈希必须能用老口令验通，否则整批迁移过来的人一个都登不进来");
        assertFalse(service.verifyPassword(TENANT, USER_ID, "Passw0rd?"),
                "错误口令仍然必须被拒");
        assertTrue(realHasher.needsUpgrade(stored.getSecret(), stored.getAlgorithm(), "bcrypt"),
                "存量弱算法必须被判定需要升级，否则首登透明重算永远不会触发");
    }

    @Test
    @DisplayName("迁入带盐 sha256 哈希后同样能用原口令验通")
    void importedSaltedSha256VerifiesWithTheOriginalPassword() {
        service.importHashedPassword(TENANT, USER_ID, PasswordHasher.ALG_SHA256_SALT,
                SHA256_SALTED, USER_SALT, OPERATOR);

        CredentialEntity stored = capturedInsert();
        when(credentialMapper.selectOne(any())).thenReturn(stored);
        assertTrue(service.verifyPassword(TENANT, USER_ID, PASSWORD));
    }

    @Test
    @DisplayName("bcrypt 哈希原样落库，不被重新哈希，盐列留空")
    void bcryptHashIsStoredVerbatim() {
        String hash = realHasher.hash(PASSWORD, PasswordHasher.ALG_BCRYPT);

        service.importHashedPassword(TENANT, USER_ID, PasswordHasher.ALG_BCRYPT, hash, null, OPERATOR);

        CredentialEntity stored = capturedInsert();
        assertEquals(hash, stored.getSecret(), "自带的强哈希不该被再哈希一次");
        assertEquals(PasswordHasher.ALG_BCRYPT, stored.getAlgorithm());
        assertNull(stored.getSalt(), "bcrypt 的盐内嵌在串里，外部盐列必须留空");
        assertEquals("PASSWORD", stored.getType());
        assertEquals("ACTIVE", stored.getStatus());
        assertEquals(1, stored.getPrimaryFlag());
        assertFalse(realHasher.needsUpgrade(stored.getSecret(), stored.getAlgorithm(), "bcrypt"),
                "已经是首选算法就不该在首登时再重算一遍");
    }

    // ============================================================ 绕开正常改密路径的三条取舍

    @Test
    @DisplayName("不过口令策略、不刷过期时间、不写密码历史，且不强制改密")
    void importBypassesPolicyExpiryAndHistory() {
        service.importHashedPassword(TENANT, USER_ID, PasswordHasher.ALG_SHA256_SALT,
                SHA256_SALTED, USER_SALT, OPERATOR);

        verify(policyService, never()).validate(any(), any(), any());
        verify(policyService, never()).getEffectivePolicy(any());
        verify(historyMapper, never()).insert(any(PasswordHistoryEntity.class));

        ArgumentCaptor<UserEntity> update = ArgumentCaptor.forClass(UserEntity.class);
        verify(userMapper).updateById(update.capture());
        assertEquals(0, update.getValue().getMustChangePassword(),
                "迁移的目的就是带着原口令继续登录，不能强制改密");
        assertNull(update.getValue().getPasswordChangedAt(),
                "按导入时刻刷新 changed_at 会为全体迁入用户额外延长一个口令有效期");
        assertNull(update.getValue().getPasswordExpiredAt());
    }

    @Test
    @DisplayName("仍发 user.password.changed：导入可以覆盖已有凭据，那在效果上就是一次改密")
    void importStillPublishesPasswordChanged() {
        service.importHashedPassword(TENANT, USER_ID, PasswordHasher.ALG_SHA256_SALT,
                SHA256_SALTED, USER_SALT, OPERATOR);

        verify(eventPublisher).publish(any(IdentityEvent.class));
        verify(auditService).record(any());
    }

    @Test
    @DisplayName("已有凭据时就地更新，不新建第二行；未提供盐时清除旧的外部盐")
    void existingCredentialIsUpdatedInPlaceAndStaleSaltCleared() {
        CredentialEntity existing = new CredentialEntity();
        existing.setId(7L);
        existing.setTenantId(TENANT);
        existing.setUserId(USER_ID);
        existing.setAlgorithm(PasswordHasher.ALG_PBKDF2_SALT);
        existing.setSecret(LEGACY_PBKDF2_HASH);
        existing.setSalt(LEGACY_PBKDF2_SALT);
        when(credentialMapper.selectOne(any())).thenReturn(existing);

        String hash = realHasher.hash(PASSWORD, PasswordHasher.ALG_BCRYPT);
        service.importHashedPassword(TENANT, USER_ID, PasswordHasher.ALG_BCRYPT, hash, null, OPERATOR);

        verify(credentialMapper, never()).insert(any(CredentialEntity.class));
        verify(credentialMapper).update(isNull(), any(LambdaUpdateWrapper.class));
    }

    // ============================================================ 导入时当场拒绝非法组合

    @Test
    @DisplayName("plain 被拒，并指向 initial_password 那条会重新哈希的正常路径")
    void plainIsRejected() {
        BizException error = assertThrows(BizException.class,
                () -> service.importHashedPassword(TENANT, USER_ID, "plain", PASSWORD, null, OPERATOR));

        assertTrue(error.getMessage().contains("initial_password"), error.getMessage());
        verify(credentialMapper, never()).insert(any(CredentialEntity.class));
    }

    @Test
    @DisplayName("拒绝pbkdf2-salt 缺盐当场：缺盐时校验恒为 false，落库会批量产生无法登录的账号")
    void keycloakWithoutSaltIsRejected() {
        BizException error = assertThrows(BizException.class,
                () -> service.importHashedPassword(TENANT, USER_ID, PasswordHasher.ALG_PBKDF2_SALT,
                        LEGACY_PBKDF2_HASH, "  ", OPERATOR));

        assertTrue(error.getMessage().contains("password_salt"), error.getMessage());
    }

    @Test
    @DisplayName("拒绝算法列为空立即：裸 hex 哈希缺少算法列无法确定校验方式")
    void blankAlgorithmIsRejected() {
        assertThrows(BizException.class,
                () -> service.importHashedPassword(TENANT, USER_ID, "", SHA256_SALTED, USER_SALT, OPERATOR));
    }

    @Test
    @DisplayName("不支持的算法（scrypt）当场拒绝")
    void unsupportedAlgorithmIsRejected() {
        BizException error = assertThrows(BizException.class,
                () -> service.importHashedPassword(TENANT, USER_ID, "scrypt", SHA256_SALTED, null, OPERATOR));

        assertTrue(error.getMessage().contains("scrypt"), error.getMessage());
    }

    @Test
    @DisplayName("声明 bcrypt 但哈希是裸 hex：形态不一致当场拒绝")
    void declaredSelfDescribingAlgorithmWithBareHashIsRejected() {
        BizException error = assertThrows(BizException.class,
                () -> service.importHashedPassword(TENANT, USER_ID, PasswordHasher.ALG_BCRYPT,
                        SHA256_SALTED, null, OPERATOR));

        assertTrue(error.getMessage().contains("形态不一致"), error.getMessage());
    }

    @Test
    @DisplayName("声明 sha256-salt 但哈希带 bcrypt 前缀：反向的形态不一致同样拒绝")
    void declaredLegacyAlgorithmWithSelfDescribingHashIsRejected() {
        String hash = realHasher.hash(PASSWORD, PasswordHasher.ALG_BCRYPT);

        assertThrows(BizException.class,
                () -> service.importHashedPassword(TENANT, USER_ID, PasswordHasher.ALG_SHA256_SALT,
                        hash, USER_SALT, OPERATOR));
    }

    @Test
    @DisplayName("空哈希当场拒绝")
    void blankHashIsRejected() {
        assertThrows(BizException.class,
                () -> service.importHashedPassword(TENANT, USER_ID, PasswordHasher.ALG_BCRYPT,
                        "   ", null, OPERATOR));
    }

    private CredentialEntity capturedInsert() {
        ArgumentCaptor<CredentialEntity> captor = ArgumentCaptor.forClass(CredentialEntity.class);
        verify(credentialMapper).insert(captor.capture());
        return captor.getValue();
    }
}