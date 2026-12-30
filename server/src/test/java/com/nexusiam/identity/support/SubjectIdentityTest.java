package com.nexusiam.identity.support;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 租户主体身份的归一与校验（纯函数，不起 Spring、不连库）。
 *
 * <p>本类的核心断言是 {@code USCC} 的校验位。该号码用于与工商登记对账，
 * 一位录入错误会把 A 公司的资质记入 B 公司，录入阶段唯一的静态校验是第 18 位，
 * 它可检出单字符错误与相邻两位数字对调这两类常见错误。校验算法实现错误时，
 * 表现为真实号码被拒绝、伪造号码被接受，两个方向均不产生错误信息。</p>
 *
 * <p>另外固定「证件类型与号码成对」这一规则：{@code NONE} 搭配号码、有类型而无号码，
 * 都是可写入库的矛盾行，读取方无法区分「尚未登记」与「已登记但未填写」。</p>
 */
class SubjectIdentityTest {

    /** 标准公开的样例代码，校验位为末位的 3；前 17 位与权重表都参与运算，改一位就验不出来。 */
    private static final String VALID_USCC = "91350100M000100Y43";

    // ============================== 归一 ==============================

    @Test
    @DisplayName("号码去掉所有空白并转大写：合同上的信用代码普遍每 6 位断一次")
    void normalizeCodeCollapsesEverySpaceAndUppercases() {
        assertEquals(VALID_USCC, SubjectIdentity.normalizeCode("9135 0100 M000100Y43"));
        assertEquals(VALID_USCC, SubjectIdentity.normalizeCode("  91350100m000100y43\t"));
        assertNull(SubjectIdentity.normalizeCode(null));
        assertNull(SubjectIdentity.normalizeCode("   "), "全空白必须归一为 null，否则唯一索引中会累积多个空号码");
    }

    @Test
    @DisplayName("类型只去首尾空白并转大写；空值留给调用方决定默认值")
    void normalizeTypeLeavesBlankToTheCaller() {
        assertEquals("ENTERPRISE", SubjectIdentity.normalizeType(" enterprise "));
        assertNull(SubjectIdentity.normalizeType(null));
        assertNull(SubjectIdentity.normalizeType("  "),
                "这里返回 null 而不是空串：applySubjectFields 靠 null 区分「没提这一项」与「提了个非法值」");
    }

    // ============================== 统一社会信用代码 ==============================

    @Test
    @DisplayName("合法号码通过：长度、字符集、校验位三项全过")
    void aValidUsccPasses() {
        assertNull(SubjectIdentity.validateCredential(SubjectIdentity.CREDENTIAL_USCC, VALID_USCC));
    }

    @Test
    @DisplayName("校验位不匹配要拒，并把正确的末位告诉用户")
    void theCheckDigitIsEnforced() {
        String wrong = "91350100M000100Y44";
        String error = SubjectIdentity.validateCredential(SubjectIdentity.CREDENTIAL_USCC, wrong);

        assertNotNull(error, "末位录入错误即放行，会将 A 企业的资质归属到 B 企业");
        assertTrue(error.contains("校验位"), () -> "要说清是哪一项没过。实际：" + error);
        assertTrue(error.contains("3"), () -> "要给出正确的末位，否则管理员只能重来一遍。实际：" + error);
    }

    @Test
    @DisplayName("字符集里没有 I、O、S、V、Z：出现了就指明第几位")
    void excludedLettersAreRejected() {
        String withI = "9I350100M000100Y43";

        String error = SubjectIdentity.validateCredential(SubjectIdentity.CREDENTIAL_USCC, withI);

        assertNotNull(error);
        assertTrue(error.contains("I、O、S、V、Z"), () -> "要说明是字符集问题。实际：" + error);
        assertTrue(error.contains("第 2 位"), () -> "要指到具体位置。实际：" + error);
    }

    @Test
    @DisplayName("长度不是 18 位要拒，并说清当前几位")
    void usccLengthIsEnforced() {
        String error = SubjectIdentity.validateCredential(SubjectIdentity.CREDENTIAL_USCC, "91350100M000100Y4");

        assertNotNull(error);
        assertTrue(error.contains("18 位") && error.contains("17"),
                () -> "只说「格式不对」的话，管理员不知道自己少抄了还是多抄了。实际：" + error);
    }

    // ============================== 成对规则 ==============================

    @Test
    @DisplayName("无登记号码 + 填了号码：拒，这正是唯一索引查不出来的那种矛盾行")
    void noneWithACodeIsRejected() {
        String error = SubjectIdentity.validateCredential(SubjectIdentity.CREDENTIAL_NONE, VALID_USCC);

        assertNotNull(error);
        assertTrue(error.contains("不应填写号码"), () -> "实际：" + error);
    }

    @Test
    @DisplayName("选了证件类型却没有号码：拒，并指向正确的动作")
    void aCredentialTypeWithoutACodeIsRejected() {
        String error = SubjectIdentity.validateCredential(SubjectIdentity.CREDENTIAL_USCC, null);

        assertNotNull(error);
        assertTrue(error.contains("无登记号码"), () -> "光报错不给出路，管理员只能来回试。实际：" + error);
    }

    @Test
    @DisplayName("词表外的证件类型：拒并列出可选值")
    void anUnknownCredentialTypeIsRejected() {
        String error = SubjectIdentity.validateCredential("ORG_ID", "123");

        assertNotNull(error);
        assertTrue(error.contains(String.join("/", SubjectIdentity.CREDENTIAL_TYPES)),
                () -> "要把可选值念一遍，因为对端是开放 API 时没有下拉框可看。实际：" + error);
    }

    @Test
    @DisplayName("境外号码不校验格式，只兜长度：各国的编号规则互不兼容")
    void overseasCodesAreNotFormatChecked() {
        assertNull(SubjectIdentity.validateCredential(SubjectIdentity.CREDENTIAL_OVERSEAS, "FC-2849103"));

        String tooLong = "O".repeat(SubjectIdentity.CODE_MAX_LENGTH + 1);
        String error = SubjectIdentity.validateCredential(SubjectIdentity.CREDENTIAL_OVERSEAS, tooLong);
        assertNotNull(error, "长度这一道必须留着：它是列宽，超了就是数据库报错而不是业务提示");
        assertTrue(error.contains(String.valueOf(SubjectIdentity.CODE_MAX_LENGTH)));
    }

    @Test
    @DisplayName("号码列为空的行，证件类型只能落成 NONE——这条不变式的另一半在这里")
    void anAbsentCodeOnlyPairsWithNone() {
        assertNull(SubjectIdentity.validateCredential(SubjectIdentity.CREDENTIAL_NONE, null));
    }

    // ============================== 词表 ==============================

    @Test
    @DisplayName("租户类型词表：取值与顺序都不许动，顺序就是控制台下拉框的顺序")
    void theTypeVocabularyIsPinned() {
        assertEquals(List.of("ENTERPRISE", "GOVERNMENT", "PUBLIC_INSTITUTION", "SOCIAL_ORG",
                        "INDIVIDUAL", "OTHER"),
                List.copyOf(SubjectIdentity.TYPES),
                "词表变了就得同步 01_core_identity.sql 的列注释与 TenantsPage 的 TENANT_TYPE_OPTIONS，"
                        + "TenantSubjectFieldsDriftTest 盯的就是这三份");
    }

    @Test
    @DisplayName("证件类型词表：NONE 必须在，因为「清空号码」要靠它落一个合法值")
    void theCredentialVocabularyIsPinned() {
        assertEquals(List.of("USCC", "OVERSEAS", "NONE"), List.copyOf(SubjectIdentity.CREDENTIAL_TYPES));
    }

    @Test
    @DisplayName("类型校验按词表判：COMPANY 这种同义词不收，否则库里会攒出两套写法")
    void typeValidationFollowsTheVocabulary() {
        assertNull(SubjectIdentity.validateType(SubjectIdentity.TYPE_ENTERPRISE));

        String error = SubjectIdentity.validateType("COMPANY");
        assertNotNull(error);
        assertTrue(error.contains(String.join("/", SubjectIdentity.TYPES)),
                () -> "要把可选值念一遍：对端是开放 API 时没有下拉框可看。实际：" + error);

        assertTrue(SubjectIdentity.validateType(null).contains("不能为空"),
                "null 进来说明调用方忘了预置缺省位，得报在这里而不是被当成一个非法值");
    }

    @Test
    @DisplayName("每个类型常量都在 TYPES 里：新增常量未加入词表，校验会把它自己拒绝")
    void everyTypeConstantIsInTheVocabulary() {
        for (String type : List.of(SubjectIdentity.TYPE_ENTERPRISE, SubjectIdentity.TYPE_GOVERNMENT,
                SubjectIdentity.TYPE_PUBLIC_INSTITUTION, SubjectIdentity.TYPE_SOCIAL_ORG,
                SubjectIdentity.TYPE_INDIVIDUAL, SubjectIdentity.TYPE_OTHER)) {
            assertTrue(SubjectIdentity.TYPES.contains(type), type + " 不在 TYPES 里");
        }
        for (String credential : List.of(SubjectIdentity.CREDENTIAL_USCC, SubjectIdentity.CREDENTIAL_OVERSEAS,
                SubjectIdentity.CREDENTIAL_NONE)) {
            assertTrue(SubjectIdentity.CREDENTIAL_TYPES.contains(credential), credential + " 不在 CREDENTIAL_TYPES 里");
        }
    }
}
