package com.nexusiam.crypto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 存量口令算法的校验。
 *
 * <p>期望值由 Python hashlib / pbkdf2_hmac 独立计算后固定写入，不由本实现生成：迁移的正确性
 * 标准是与源系统逐位一致，以被测实现自证不构成验证。非 ASCII 口令单独覆盖，因为 JCE 的
 * PBEKeySpec 只取 char 低 8 位，中文口令会全部失配。</p>
 */
class PasswordHasherLegacyTest {

    private static final String PASSWORD = "Passw0rd!";
    private static final String CN_PASSWORD = "密码Test1";
    private static final String WRONG = "Passw0rd?";
    private static final String USER_SALT = "usersalt42";
    private static final String LEGACY_PBKDF2_SALT = "a2V5Y2xvYWtzYWx0MTIzNA==";
    private static final String DJANGO_SALT = "djsalt99";

    private final PasswordHasher hasher = new PasswordHasher();

    @Test
    @DisplayName("md5-user-salt：H(H(口令)+盐)，无盐时退化成 H(口令)")
    void md5UserSalt() {
        assertTrue(hasher.matches(PASSWORD, "522833455701734c6f04f9b55a23f74d",
                PasswordHasher.ALG_MD5_USER_SALT, USER_SALT));
        assertTrue(hasher.matches(PASSWORD, "47b7bfb65fa83ac9a71dcb0f6296bb6e",
                PasswordHasher.ALG_MD5_USER_SALT, null));
        assertTrue(hasher.matches(PASSWORD, "47b7bfb65fa83ac9a71dcb0f6296bb6e",
                PasswordHasher.ALG_MD5_USER_SALT, ""));
    }

    @Test
    @DisplayName("md5-user-salt 无盐的历史形态：对已哈希过一次的口令再哈希")
    void md5UserSaltLegacyDoubleHash() {
        assertTrue(hasher.matches(PASSWORD, "1910efa2365ca60c63d421f81a441bfa",
                PasswordHasher.ALG_MD5_USER_SALT, null));
    }

    @Test
    @DisplayName("sha256-salt：带盐与无盐两种形态")
    void sha256Salt() {
        assertTrue(hasher.matches(PASSWORD,
                "969643a4cd95cb962b4e028680957ae1535ffbf479eceea2e49892af5854d8fa",
                PasswordHasher.ALG_SHA256_SALT, USER_SALT));
        assertTrue(hasher.matches(PASSWORD,
                "e66860546f18cdbbcd86b35e18b525bffc67f772c650cedfe3ff7a0026fa1dee",
                PasswordHasher.ALG_SHA256_SALT, null));
    }

    @Test
    @DisplayName("迁移过来的大写 hex 也能校验：导出数据的 hex 大小写不统一")
    void uppercaseHexIsAccepted() {
        assertTrue(hasher.matches(PASSWORD,
                "969643A4CD95CB962B4E028680957AE1535FFBF479ECEEA2E49892AF5854D8FA",
                PasswordHasher.ALG_SHA256_SALT, USER_SALT));
    }

    @Test
    @DisplayName("sha512-salt：带盐与无盐两种形态")
    void sha512Salt() {
        assertTrue(hasher.matches(PASSWORD,
                "7e85561dee456256c512e4570fc4efbe353130cbce8493b106582b47bc0fea82"
                        + "fe97c6e7669931e0f6360ba84231c434992291eafddf2b7fffb28128a829610e",
                PasswordHasher.ALG_SHA512_SALT, USER_SALT));
        assertTrue(hasher.matches(PASSWORD,
                "a1d9a9e99e70ece06f6ef5782627cac869db9754ac6dfab01ff47900def77f58"
                        + "1b562e6f82be47887ff9c0d58e2f0a622d396a472f07caea2ddaf83c77bff689",
                PasswordHasher.ALG_SHA512_SALT, null));
    }

    @Test
    @DisplayName("pbkdf2-salt：27500 轮 / 64 字节，盐是 base64")
    void keycloakPbkdf2() {
        assertTrue(hasher.matches(PASSWORD,
                "d6TowAfWCHEBpGY7ZVOCbENIrjSaa+0hMJWk7yPHSMQXBccCklIRE2B/IjPokKw"
                        + "PcpoBmZi+baeGUYlkltjJAQ==",
                PasswordHasher.ALG_PBKDF2_SALT, LEGACY_PBKDF2_SALT));
    }

    @Test
    @DisplayName("pbkdf2-salt 的中文口令：按 UTF-8 取字节才能与外部 IdP 固定值一致")
    void keycloakPbkdf2NonAscii() {
        assertTrue(hasher.matches(CN_PASSWORD,
                "epssZ/4Ly5FS5uZ/H+r7SuSdLbaFNYuo1krmxKqvPfcXa6a+XoxrHXpSN6R8tFU"
                        + "dFLIS5aV5jZmD6XazJTSRRw==",
                PasswordHasher.ALG_PBKDF2_SALT, LEGACY_PBKDF2_SALT));
    }

    @Test
    @DisplayName("pbkdf2-django：自带算法前缀，盐是原文，两列为空也能校验")
    void selfDescribingPbkdf2() {
        String stored = "pbkdf2_sha256$260000$djsalt99$5YKhDdiRflrqWWXmSVpdNIczjvyMikgZpqKEjYs0oyc=";
        assertTrue(hasher.matches(PASSWORD, stored, PasswordHasher.ALG_PBKDF2_DJANGO, DJANGO_SALT));
        assertTrue(hasher.matches(PASSWORD, stored));
    }

    @Test
    @DisplayName("pbkdf2-django 的中文口令")
    void selfDescribingPbkdf2NonAscii() {
        assertTrue(hasher.matches(CN_PASSWORD,
                "pbkdf2_sha256$260000$djsalt99$UDQip6GL9Xto716xiPaUMiHAf6wzCTt08WNFpPCVOMc=",
                PasswordHasher.ALG_PBKDF2_DJANGO, DJANGO_SALT));
    }

    @Test
    @DisplayName("plain：仅当凭据行显式声明 plain 时才按明文比对")
    void plain() {
        assertTrue(hasher.matches(PASSWORD, PASSWORD, PasswordHasher.ALG_PLAIN, null));
        assertFalse(hasher.matches(WRONG, PASSWORD, PasswordHasher.ALG_PLAIN, null));
        // 没有声明算法时绝不把裸串当明文比对，否则任何哈希串都会被当成口令原文
        assertFalse(hasher.matches(PASSWORD, PASSWORD));
    }

    @ParameterizedTest
    @ValueSource(strings = {PasswordHasher.ALG_MD5_USER_SALT, PasswordHasher.ALG_SHA256_SALT,
            PasswordHasher.ALG_SHA512_SALT, PasswordHasher.ALG_PBKDF2_SALT,
            PasswordHasher.ALG_PBKDF2_DJANGO, PasswordHasher.ALG_PLAIN})
    @DisplayName("六种存量算法一律拒绝签发新口令：配成 plain 会导致全库明文落盘")
    void legacyAlgorithmsCannotIssueNewHashes(String algorithm) {
        assertThrows(IllegalArgumentException.class, () -> hasher.hash(PASSWORD, algorithm));
        assertTrue(hasher.isLegacy(algorithm));
    }

    @Test
    @DisplayName("存量算法一律判定需要升级，否则弱哈希永远不会被重算")
    void legacyAlwaysNeedsUpgrade() {
        String md5 = "522833455701734c6f04f9b55a23f74d";
        assertTrue(hasher.needsUpgrade(md5, PasswordHasher.ALG_MD5_USER_SALT, PasswordHasher.ALG_BCRYPT));
        // 不带算法列时 algorithmOf 会将裸 hex 判定为 bcrypt，因此必须先读声明列
        assertFalse(hasher.needsUpgrade(md5, PasswordHasher.ALG_BCRYPT));
    }

    @Test
    @DisplayName("错误口令在每种存量算法下都不通过")
    void wrongPasswordRejectedEverywhere() {
        assertFalse(hasher.matches(WRONG, "522833455701734c6f04f9b55a23f74d",
                PasswordHasher.ALG_MD5_USER_SALT, USER_SALT));
        assertFalse(hasher.matches(WRONG,
                "969643a4cd95cb962b4e028680957ae1535ffbf479eceea2e49892af5854d8fa",
                PasswordHasher.ALG_SHA256_SALT, USER_SALT));
        assertFalse(hasher.matches(WRONG,
                "d6TowAfWCHEBpGY7ZVOCbENIrjSaa+0hMJWk7yPHSMQXBccCklIRE2B/IjPokKw"
                        + "PcpoBmZi+baeGUYlkltjJAQ==",
                PasswordHasher.ALG_PBKDF2_SALT, LEGACY_PBKDF2_SALT));
        assertFalse(hasher.matches(WRONG,
                "pbkdf2_sha256$260000$djsalt99$5YKhDdiRflrqWWXmSVpdNIczjvyMikgZpqKEjYs0oyc=",
                PasswordHasher.ALG_PBKDF2_DJANGO, DJANGO_SALT));
    }

    @Test
    @DisplayName("畸形存量哈希不抛异常，一律判不通过")
    void malformedLegacyHashesAreRejected() {
        assertFalse(hasher.matches(PASSWORD, "not-a-hash", PasswordHasher.ALG_MD5_USER_SALT, USER_SALT));
        assertFalse(hasher.matches(PASSWORD, "pbkdf2_sha256$abc$salt$hash",
                PasswordHasher.ALG_PBKDF2_DJANGO, DJANGO_SALT));
        assertFalse(hasher.matches(PASSWORD, "pbkdf2_sha256$0$salt$hash",
                PasswordHasher.ALG_PBKDF2_DJANGO, DJANGO_SALT));
        assertFalse(hasher.matches(PASSWORD, "pbkdf2_sha256$260000$salt",
                PasswordHasher.ALG_PBKDF2_DJANGO, DJANGO_SALT));
        assertFalse(hasher.matches(PASSWORD, "d6TowAfWCHEBpGY7ZVOCbENIrjSaa",
                PasswordHasher.ALG_PBKDF2_SALT, "!!!not-base64!!!"));
        assertFalse(hasher.matches(PASSWORD, "d6TowAfWCHEBpGY7ZVOCbENIrjSaa",
                PasswordHasher.ALG_PBKDF2_SALT, null));
    }

    @Test
    @DisplayName("自有三种算法不受影响：签发→校验闭环，含中文口令")
    void ownAlgorithmsStillRoundTrip() {
        for (String algorithm : new String[]{PasswordHasher.ALG_BCRYPT,
                PasswordHasher.ALG_ARGON2, PasswordHasher.ALG_SM3}) {
            for (String password : new String[]{PASSWORD, CN_PASSWORD}) {
                String hash = hasher.hash(password, algorithm);
                assertTrue(hasher.matches(password, hash), algorithm + " 应能校验自己签发的哈希");
                assertTrue(hasher.matches(password, hash, algorithm, null));
                assertFalse(hasher.matches(WRONG, hash, algorithm, null));
                assertEquals(algorithm, hasher.algorithmOf(hash));
                assertFalse(hasher.needsUpgrade(hash, algorithm, algorithm));
            }
        }
    }

    @Test
    @DisplayName("默认签发仍是 bcrypt，空算法名不改变行为")
    void defaultIsBcrypt() {
        assertEquals(PasswordHasher.ALG_BCRYPT, hasher.algorithmOf(hasher.hash(PASSWORD)));
        assertEquals(PasswordHasher.ALG_BCRYPT, hasher.algorithmOf(hasher.hash(PASSWORD, null)));
    }

    @Test
    @DisplayName("空口令 / 空哈希一律不通过")
    void nullAndBlankGuards() {
        assertFalse(hasher.matches(null, "47b7bfb65fa83ac9a71dcb0f6296bb6e",
                PasswordHasher.ALG_MD5_USER_SALT, null));
        assertFalse(hasher.matches(PASSWORD, null, PasswordHasher.ALG_MD5_USER_SALT, null));
        assertFalse(hasher.matches(PASSWORD, "  ", PasswordHasher.ALG_MD5_USER_SALT, null));
    }
}