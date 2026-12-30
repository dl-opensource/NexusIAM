package com.nexusiam.sso.federation.provider;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * 按 {@code type} 分派到具体适配器。
 *
 * <p>{@link #UNSUPPORTED} 里的类型是<b>刻意没有实现</b>的：在保存时用中文精确拒绝，
 * 并在 provider-catalog 里把 {@code available=false} 暴露给前端，而不是留一个运行期抛异常的适配器。
 * <b>真正实现了的类型必须从这张表里移除</b>，否则构造时会直接拒注册。</p>
 */
@Slf4j
@Component
public class ProviderRegistry {

    /** 未实现类型的展示信息：标签、分组与「为什么没有」的原文。 */
    private record UnsupportedSpec(String label, String group, String reason) {
    }

    /**
     * DDL 注释里声明过、但本版本没有真实实现的类型。
     *
     * <p>SAML 已实现（{@code provider.impl.SamlUpstreamProviderAdapter}）：
     * 作为 SP 消费上游 IdP 的 HTTP-POST 断言。仍未实现的是 <b>IdP-Initiated</b>（无 state 可绑定发起方）
     * 与断言解密（没有解密能力）。</p>
     */
    private static final Map<String, UnsupportedSpec> UNSUPPORTED = Map.of(
            "LDAP", new UnsupportedSpec("LDAP / Active Directory", "ENTERPRISE",
                    "LDAP 是同步协议而非浏览器联邦登录协议，无法用于扫码/跳转登录。"
                            + "请在「身份源」中配置 LDAP 做账号同步，登录请使用 OIDC/OAuth2 或厂商扫码"));

    private final Map<String, ProviderAdapter> adapters = new LinkedHashMap<>();

    public ProviderRegistry(List<ProviderAdapter> providerAdapters) {
        for (ProviderAdapter adapter : providerAdapters) {
            String type = adapter.type().toUpperCase(Locale.ROOT);
            if (UNSUPPORTED.containsKey(type)) {
                throw new IllegalStateException("类型 " + type + " 已声明为不支持，不应注册适配器");
            }
            ProviderAdapter previous = adapters.put(type, adapter);
            if (previous != null) {
                throw new IllegalStateException("重复注册的上游提供方适配器: " + type);
            }
        }
        log.info("[federation] 已注册上游提供方适配器 {} 种: {}", adapters.size(), adapters.keySet());
    }

    public Optional<ProviderAdapter> find(String type) {
        if (type == null || type.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(adapters.get(type.trim().toUpperCase(Locale.ROOT)));
    }

    /** 取适配器；类型未实现时给出可操作的中文报错。 */
    public ProviderAdapter require(String type) {
        String normalized = type == null ? "" : type.trim().toUpperCase(Locale.ROOT);
        ProviderAdapter adapter = adapters.get(normalized);
        if (adapter != null) {
            return adapter;
        }
        UnsupportedSpec spec = UNSUPPORTED.get(normalized);
        if (spec != null) {
            throw new BizException(ErrorCode.PROTOCOL_UNSUPPORTED,
                    "上游类型 " + normalized + " 暂不支持：" + spec.reason());
        }
        throw new BizException(ErrorCode.PROTOCOL_UNSUPPORTED,
                "未知的上游身份提供方类型: " + normalized + "，可选值 " + supportedTypes());
    }

    public boolean isSupported(String type) {
        return find(type).isPresent();
    }

    public String unsupportedReason(String type) {
        UnsupportedSpec spec = type == null ? null : UNSUPPORTED.get(type.trim().toUpperCase(Locale.ROOT));
        return spec == null ? null : spec.reason();
    }

    public List<String> supportedTypes() {
        return List.copyOf(adapters.keySet());
    }

    /** 全部配置契约：已实现的排前面，未实现的排在后面并标注原因。 */
    public List<ProviderCatalogVO> catalogs() {
        List<ProviderCatalogVO> result = new ArrayList<>(adapters.size() + UNSUPPORTED.size());
        adapters.values().stream()
                .map(ProviderAdapter::catalog)
                .sorted(Comparator.comparing(ProviderCatalogVO::getGroup,
                                Comparator.nullsLast(Comparator.naturalOrder()))
                        .thenComparing(ProviderCatalogVO::getType))
                .forEach(result::add);
        UNSUPPORTED.forEach((type, spec) -> result.add(ProviderCatalogVO.builder()
                .type(type)
                .label(spec.label())
                .group(spec.group())
                .description(spec.reason())
                .available(false)
                .unavailableReason(spec.reason())
                .fields(List.of())
                .build()));
        return result;
    }

    /** 保存校验用的全部合法类型（含明确不支持的，便于给出更精确的报错）。 */
    public List<String> declaredTypes() {
        List<String> types = new ArrayList<>(adapters.keySet());
        types.addAll(UNSUPPORTED.keySet());
        types.sort(Comparator.naturalOrder());
        return types;
    }
}
