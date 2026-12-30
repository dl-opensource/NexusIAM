package com.nexusiam.identity.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 主机名识别租户的边界。
 *
 * <p>{@code tenantCodeFromHost} / {@code suffixesOf} / {@code hostOf} 都是纯函数，因此不起 Spring、
 * 不连库，直接固定「哪些 Host 可解析为租户」这条规则。
 *
 * <p>不得取第一段 label 直接查 code：Host 头由调用方可控，将任意域名（{@code hzy.evil.com}）
 * 解析到本服务即可取得 hzy 的门户，租户名、品牌、登录页配置全部回显而地址栏为攻击者的域名，
 * 构成仿冒登录页。规则必须先确认 host 落在本服务自身的域名后缀之下，再取前缀。</p>
 */
class TenantResolverDomainTest {

    private static final String BASE = "iam.example.com";

    private static final List<String> SUFFIXES = TenantResolverImpl.suffixesOf(BASE, null);

    @Test
    @DisplayName("base 根域与其父域都是租户根域：hzy.iam.example.com 与 hzy.example.com 都得出 hzy")
    void bothTheBaseHostAndItsParentAreTenantRoots() {
        assertEquals(List.of("iam.example.com", "example.com"), SUFFIXES,
                "必须按长度降序：hzy.iam.example.com 要按 iam.example.com 剥一级得到 hzy，"
                        + "按 example.com 会剥成 hzy.iam，多级前缀不是租户编码");

        assertEquals(Optional.of("hzy"), TenantResolverImpl.tenantCodeFromHost("hzy.iam.example.com", BASE, SUFFIXES));
        assertEquals(Optional.of("hzy"), TenantResolverImpl.tenantCodeFromHost("hzy.example.com", BASE, SUFFIXES));
    }

    @Test
    @DisplayName("base 根域本身不按子域拆——它是平台入口，不是某个租户的子域")
    void theBaseHostIsNeverATenant() {
        assertEquals(Optional.empty(), TenantResolverImpl.tenantCodeFromHost(BASE, BASE, SUFFIXES),
                "iam.example.com 若按 example.com 剥一级会得到 iam：那样只要存在编码为 iam 的租户，"
                        + "平台入口就会被那个租户接管");
    }

    @Test
    @DisplayName("多级子域不猜成租户：a.b.iam.example.com 要求显式登记域名")
    void multiLevelLabelsAreRejected() {
        assertEquals(Optional.empty(),
                TenantResolverImpl.tenantCodeFromHost("a.b.iam.example.com", BASE, SUFFIXES));
    }

    @Test
    @DisplayName("陌生域名一律不认：这是 Host 头可控带来的仿冒入口")
    void foreignHostsNeverResolveToATenant() {
        assertEquals(Optional.empty(), TenantResolverImpl.tenantCodeFromHost("hzy.evil.com", BASE, SUFFIXES));
        assertEquals(Optional.empty(), TenantResolverImpl.tenantCodeFromHost("evil.com", BASE, SUFFIXES));
        assertEquals(Optional.empty(), TenantResolverImpl.tenantCodeFromHost("example.com", BASE, SUFFIXES));
    }

    @Test
    @DisplayName("两段式 base 不再往上取父域：example.com 的父亲是 com，那是公共后缀")
    void aTwoLabelBaseHasNoUsableParent() {
        assertEquals(List.of("example.com"), TenantResolverImpl.suffixesOf("example.com", null),
                "把 com 当租户根域等于放行全网");
    }

    @Test
    @DisplayName("显式补充的后缀同样生效，大小写与空白均归一，空项直接丢弃")
    void extraSuffixesAreNormalizedAndHonoured() {
        List<String> suffixes = TenantResolverImpl.suffixesOf(BASE, " corp.example , ,ACME.TEST ");

        assertTrue(suffixes.contains("corp.example"), suffixes.toString());
        assertTrue(suffixes.contains("acme.test"), suffixes.toString());
        assertEquals(Optional.of("hzy"),
                TenantResolverImpl.tenantCodeFromHost("hzy.corp.example", BASE, suffixes));
    }

    @Test
    @DisplayName("BASE_URL 解析不出 host 时子域回落整体关闭，而不是退化成「取首段」")
    void anUnparsableBaseUrlDisablesSubdomainFallback() {
        assertNull(TenantResolverImpl.hostOf("iam.example.com"), "没有 scheme 的字符串取不出 host");
        assertNull(TenantResolverImpl.hostOf(""));
        assertEquals(Optional.empty(),
                TenantResolverImpl.tenantCodeFromHost("hzy.iam.example.com", null,
                        TenantResolverImpl.suffixesOf(null, null)));
    }

    @Test
    @DisplayName("hostOf 接受带端口 / 路径 / 大小写的地址")
    void hostOfHandlesTheUsualShapes() {
        assertEquals("iam.example.com", TenantResolverImpl.hostOf("https://IAM.example.com:8443/oauth2"));
        assertEquals("localhost", TenantResolverImpl.hostOf("http://localhost:8080"));
    }
}
