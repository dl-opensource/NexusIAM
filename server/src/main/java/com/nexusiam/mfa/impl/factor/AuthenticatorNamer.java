package com.nexusiam.mfa.impl.factor;

import com.webauthn4j.data.AuthenticatorTransport;

import java.util.Collection;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 由凭证自带的元信息派生用户可识别的认证器名称。
 *
 * <p>型号只认 AAGUID，不认 User-Agent：UA 描述的是发起注册的机器上的浏览器，
 * 同一台机器上的 YubiKey 与系统自带的 Windows Hello 上报的 UA 完全相同，
 * 以 UA 作型号会给两个不同的凭证赋予同一名称。UA 派生出的浏览器与系统描述归
 * device_name，它表达的是注册环境。</p>
 *
 * <p>默认名不可省略：{@code navigator.credentials.create()} 的界面由浏览器与操作系统绘制，
 * 其中不含命名输入项，用户不填即无处可填。列表内多个凭证名称完全相同时，
 * 用户无法确定应删除哪一个，误删会导致自身被锁定。</p>
 */
final class AuthenticatorNamer {

    /** 与 nxi_mfa_webauthn.authenticator_name VARCHAR(128) 对齐。 */
    static final int NAME_MAX_LENGTH = 128;

    private static final String SEPARATOR = " · ";
    /** 编号兜底上限。used 是有限集合，正常情况下不会耗尽；该常量用于防止异常数据导致循环不终止。 */
    private static final int MAX_SEQUENCE = 999;

    private static final Map<String, String> MODELS = new HashMap<>();

    static {
        // Microsoft Windows Hello，两条分别是软件认证器与硬件 TPM 认证器
        put("08987058-cadc-4b81-b6e1-30de50dcbe96", "Windows Hello");
        put("9ddd1817-af5a-4672-a2b9-3e3dd95000a9", "Windows Hello");
        // Apple iCloud 钥匙串（Touch ID / Face ID），后一条是企业受管设备下发的那族
        put("fbfc3007-154e-4ecc-8c0b-6e020557d7bd", "iCloud 钥匙串");
        put("dd4ec289-e01d-41c9-bb89-70fa845d4bf2", "iCloud 钥匙串（受管理）");
        // Google：Android 上的密码管理工具，以及 Chrome 早期自带的软件认证器
        put("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4", "Google 密码管理工具");
        put("adce0002-35bc-c60a-648b-0b25f1f05503", "Chrome（Android）");
        // Yubico：型号无法逐条确证的只标到品牌，不给出可能错误的型号
        put("cb69481e-8ff7-4039-93ec-0a2729a154a8", "YubiKey");
        put("f8a011f3-8c0a-4d15-8006-17111f9edc7d", "YubiKey");
        put("fa2b99dc-9e39-4257-8f92-4a30d23c4118", "YubiKey");
        put("b92c3f9a-c014-4056-887f-140a2501163b", "YubiKey");
        put("149a2021-8ef6-4133-96b8-81f8d5b7f1f5", "YubiKey");
        put("6d44ba9b-f6ec-2e49-b930-0c8fe920cb73", "YubiKey");
        put("ee882879-721c-4913-9775-3dfcce97072a", "YubiKey 5");
        put("2fc0579f-8113-47ea-b116-bb5a8db9202a", "YubiKey 5");
        put("73bb0cd4-e502-49b8-9c6f-b59445bf720b", "YubiKey 5（FIPS）");
        put("c5ef55ff-ad9a-4b9f-b580-adebafe026d0", "YubiKey 5Ci");
        // 飞天诚信 BioPass，国产安全密钥中常见的一族
        put("0bb43545-fd2c-418a-87fe-0f72331d16d5", "飞天诚信 BioPass");
        put("77010bd7-212a-4fc9-b236-d2ca5e9d4084", "飞天诚信 BioPass");
        // 密码管理器托管的通行密钥；识别该来源可表明凭据随 1Password 同步而非绑定设备
        put("bada5566-a7aa-401f-bd96-45619a55120d", "1Password");
    }

    private AuthenticatorNamer() {
    }

    private static void put(String aaguid, String label) {
        MODELS.put(normalize(aaguid), label);
    }

    /**
     * 派生默认名：型号 + 该凭证的存放位置。
     *
     * @param aaguid          attestedCredentialData 里的 AAGUID，全零表示认证器未上报型号
     * @param backupEligible  凭据是否可被厂商同步，这是区分「通行密钥」与「实体安全密钥」的唯一可靠信号
     * @param transports      浏览器上报的传输方式，可能为空
     */
    static String describe(String aaguid, boolean backupEligible, Set<AuthenticatorTransport> transports) {
        String model = MODELS.get(normalize(aaguid));
        // 无法识别型号时按可同步性定性：可同步的是通行密钥，不可同步的是实体安全密钥
        String base = model != null ? model : (backupEligible ? "通行密钥" : "安全密钥");
        String placement = placement(transports);
        return placement == null ? base : base + SEPARATOR + placement;
    }

    /**
     * 同名同型的第二个凭证必须仍可区分，否则用户删除时无法确定目标。
     * 编号从 2 起：第一个凭证不带编号。
     */
    static String distinguish(String name, Collection<String> used) {
        if (used == null || !used.contains(name)) {
            return name;
        }
        int sequence = 2;
        String candidate = name + SEPARATOR + "#" + sequence;
        while (used.contains(candidate) && sequence < MAX_SEQUENCE) {
            sequence += 1;
            candidate = name + SEPARATOR + "#" + sequence;
        }
        return candidate;
    }

    /**
     * 传输方式表明该凭证的存放位置，是用户区分多台设备的主要线索。
     * internal 优先于 hybrid：在手机上注册时浏览器两条都会上报，但凭证确实位于该手机。
     */
    private static String placement(Set<AuthenticatorTransport> transports) {
        if (transports == null || transports.isEmpty()) {
            return null;
        }
        if (transports.contains(AuthenticatorTransport.INTERNAL)) {
            return "本机";
        }
        if (transports.contains(AuthenticatorTransport.HYBRID)) {
            return "跨设备";
        }
        if (transports.contains(AuthenticatorTransport.USB)
                || transports.contains(AuthenticatorTransport.NFC)
                || transports.contains(AuthenticatorTransport.BLE)) {
            return "外接";
        }
        return null;
    }

    private static String normalize(String aaguid) {
        if (aaguid == null) {
            return "";
        }
        // 去连字符再小写：FIDO 元数据带连字符，部分固件上报 32 位纯十六进制，两种写法都需命中
        return aaguid.trim().replace("-", "").toLowerCase(Locale.ROOT);
    }
}
