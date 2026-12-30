package com.nexusiam.identity.support;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 租户的主体身份：类型词表、登记号码的归一与校验。
 *
 * <p>「租户类型 + 证件类型 + 证件号码」是一组，不是三个独立列。只提供
 * {@code social_credit_code} 一列时，所有非大陆主体只能留空或填入虚假号码，
 * 而该字段的用途是与工商系统对账，引入虚假数据后即失去该用途。
 * 号码与类型必须同时判定才有意义，因此两者由同一入口归一与校验。</p>
 *
 * <p>词表只在此处定义一份：{@code nxi_tenant.tenant_type} 的列注释、控制台下拉框、
 * 开放 API 的取值范围都必须与 {@link #TYPES} 一致，
 * {@code TenantSubjectFieldsDriftTest} 以扫描式断言固定该一致性。</p>
 */
public final class SubjectIdentity {

    /** 企业法人，含公司、合伙企业、个人独资企业。 */
    public static final String TYPE_ENTERPRISE = "ENTERPRISE";
    /** 机关单位。 */
    public static final String TYPE_GOVERNMENT = "GOVERNMENT";
    /** 事业单位，如公立医院、公办学校。 */
    public static final String TYPE_PUBLIC_INSTITUTION = "PUBLIC_INSTITUTION";
    /** 社会团体、民办非企业单位、基金会等社会组织。 */
    public static final String TYPE_SOCIAL_ORG = "SOCIAL_ORG";
    /** 自然人或个体工商户，没有法人资格。 */
    public static final String TYPE_INDIVIDUAL = "INDIVIDUAL";
    /** 归不进上面几类的主体。留这一档是为了让「其他」成为一个诚实的选项，而不是逼人选错。 */
    public static final String TYPE_OTHER = "OTHER";

    /** 顺序即控制台下拉框的展示顺序，所以用 {@link LinkedHashSet} 而不是 {@code Set.of}。 */
    public static final Set<String> TYPES = Collections.unmodifiableSet(new LinkedHashSet<>(java.util.List.of(
            TYPE_ENTERPRISE, TYPE_GOVERNMENT, TYPE_PUBLIC_INSTITUTION, TYPE_SOCIAL_ORG, TYPE_INDIVIDUAL, TYPE_OTHER
    )));

    /** 中国大陆 18 位统一社会信用代码（GB 32100-2015），带校验位。 */
    public static final String CREDENTIAL_USCC = "USCC";
    /** 境外注册号码：各国格式不一，只校验长度与字符集，不计算校验位。 */
    public static final String CREDENTIAL_OVERSEAS = "OVERSEAS";
    /** 没有登记号码。号码为空时证件类型只能是这一档。 */
    public static final String CREDENTIAL_NONE = "NONE";

    public static final Set<String> CREDENTIAL_TYPES = Collections.unmodifiableSet(new LinkedHashSet<>(java.util.List.of(
            CREDENTIAL_USCC, CREDENTIAL_OVERSEAS, CREDENTIAL_NONE
    )));

    /** 号码列宽，与 {@code 01_core_identity.sql} 的 {@code social_credit_code VARCHAR(32)} 对齐。 */
    public static final int CODE_MAX_LENGTH = 32;

    /** GB 32100-2015 代码字符集：31 个字符，不用 I、O、S、V、Z（形近易混）。字符在下标里的位置就是它的数值。 */
    private static final String USCC_CHARS = "0123456789ABCDEFGHJKLMNPQRTUWXY";
    /** 前 17 位的加权因子，标准里定义为 {@code Wi = MOD(3^(i-1), 31)}，表值取标准附录。 */
    private static final int[] USCC_WEIGHTS = {1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28};
    private static final int USCC_LENGTH = 18;

    private SubjectIdentity() {
    }

    /** 类型归一：去首尾空白、转大写。空值原样返回 null，由调用方决定用什么默认值。 */
    public static String normalizeType(String value) {
        return value == null || value.isBlank() ? null : value.trim().toUpperCase();
    }

    /**
     * 号码归一：去掉<b>所有</b>空白并转大写，全空归一成 null。
     *
     * <p>去中间的空格而不只是首尾：抄在合同上的信用代码普遍每 6 位断一次，
     * 而唯一约束与对外核对都按整串比对——留着空格就是两条不同的记录，
     * 于是「这个主体已经开过租户了」这件事查不出来。</p>
     */
    public static String normalizeCode(String value) {
        if (value == null) {
            return null;
        }
        String collapsed = value.replaceAll("\\s", "").toUpperCase();
        return collapsed.isEmpty() ? null : collapsed;
    }

    /** 校验租户类型。返回 {@code null} 表示通过，否则是给用户看的原因。 */
    public static String validateType(String type) {
        if (type == null) {
            return "租户类型不能为空";
        }
        return TYPES.contains(type) ? null : "非法的租户类型: " + type + "，可选值 " + String.join("/", TYPES);
    }

    /**
     * 校验「证件类型 + 号码」这一组。返回 {@code null} 表示通过，否则是给用户看的原因。
     *
     * <p>号码为空时只接受 {@link #CREDENTIAL_NONE}：留一个 {@code USCC} 配空号码的行，
     * 读的人无法判断这是「还没登记」还是「登记了但没填」。</p>
     *
     * <p>{@link #CREDENTIAL_USCC} 走完整的国标校验（长度、字符集、校验位），因为它有唯一的
     * 算法可言；{@link #CREDENTIAL_OVERSEAS} 不校验格式——各国的编号规则互不兼容，
     * 强行套用单一正则会拒绝真实号码并放行伪造号码。</p>
     */
    public static String validateCredential(String credentialType, String code) {
        String type = normalizeType(credentialType);
        if (type == null || !CREDENTIAL_TYPES.contains(type)) {
            return "非法的证件类型: " + credentialType + "，可选值 " + String.join("/", CREDENTIAL_TYPES);
        }
        if (CREDENTIAL_NONE.equals(type)) {
            return code == null ? null : "证件类型为「无登记号码」时不应填写号码";
        }
        if (code == null) {
            return "填写了证件类型就必须有对应号码；确实没有登记号码请把证件类型改为「无登记号码」";
        }
        if (code.length() > CODE_MAX_LENGTH) {
            return "登记号码不能超过 " + CODE_MAX_LENGTH + " 位";
        }
        if (CREDENTIAL_USCC.equals(type)) {
            return validateUscc(code);
        }
        return null;
    }

    /**
     * 统一社会信用代码本体校验：长度、字符集、第 18 位校验位（GB 32100-2015 附录 B 的算法）。
     *
     * <p>校验位不是可选项。该号码用于与工商登记对账，一位录入错误会把 A 公司的资质
     * 记入 B 公司，录入阶段唯一的静态校验就是这一位，它可检出单字符错误
     * 与相邻两位数字对调这两类最常见的录入错误。</p>
     */
    private static String validateUscc(String code) {
        if (code.length() != USCC_LENGTH) {
            return "统一社会信用代码必须是 " + USCC_LENGTH + " 位，当前 " + code.length() + " 位";
        }
        int sum = 0;
        for (int i = 0; i < USCC_WEIGHTS.length; i++) {
            int value = USCC_CHARS.indexOf(code.charAt(i));
            if (value < 0) {
                return "统一社会信用代码不含字母 I、O、S、V、Z，第 " + (i + 1) + " 位非法";
            }
            sum += value * USCC_WEIGHTS[i];
        }
        int check = USCC_CHARS.indexOf(code.charAt(USCC_LENGTH - 1));
        if (check < 0) {
            return "统一社会信用代码的校验位非法";
        }
        int expected = USCC_CHARS.indexOf(usccCheckChar(sum));
        return check == expected ? null
                : "统一社会信用代码校验位不匹配（末位应为 " + (expected < 0 ? "?" : USCC_CHARS.charAt(expected)) + "）";
    }

    /** 由前 17 位的加权和算出校验字符：{@code 31 - (sum mod 31)}，结果为 31 时取字符集首位。 */
    private static char usccCheckChar(int sum) {
        int value = 31 - sum % 31;
        return USCC_CHARS.charAt(value == 31 ? 0 : value);
    }
}
