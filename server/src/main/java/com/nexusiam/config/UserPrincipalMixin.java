package com.nexusiam.config;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.nexusiam.identity.principal.UserPrincipal;

/**
 * 让 {@link UserPrincipal} 通过 Spring Security 的 Jackson 类型白名单。
 *
 * <p>有两处会持久化并读回认证主体：Redis 中的 HTTP 会话，以及 oauth2_authorization 表的
 * attributes 列（Spring Authorization Server 存 {@code java.security.Principal}）。两处各自持有
 * 独立的 ObjectMapper，都启用了白名单校验。少注册一处表现为登录成功，但下一个请求返回 500
 * 并报 not in the allowlist，且仅在使用该路径时暴露（会话问题出现在 /oauth2/authorize，
 * 授权记录问题出现在 /oauth2/token）。因此 MixIn 抽出共用。</p>
 *
 * <p>{@code authorities} 必须排除：它是由 platformAdmin / roleCodes / permissionCodes 推导的
 * 只读 getter，没有 setter，Jackson 按 setterless 集合处理，即取出实例再向其中添加元素，在多态
 * 类型下报 "no way to handle typed deser with setterless yet"。{@code ignoreUnknown} 对其无效，
 * 因为通过 getter 它属于已知属性。认证令牌自身的 authorities 由 Spring Security 单独序列化，
 * 此处排除不丢失信息。</p>
 *
 * <p>其余派生属性（enabled、human 等标量只读 getter）由 {@code ignoreUnknown} 在读回时跳过，
 * 后续对主体增删字段不会使已存活的会话失效。</p>
 *
 * <p>另有一条同源约束不在本类体现：白名单仅放行 ArrayList、Collections$EmptyMap 这类可反序列化
 * 的具体类型，{@code List.of()} 会写为 {@code java.util.ImmutableCollections$ListN}，既不在白名单中
 * 也没有公开构造器。因此构造主体时集合必须使用 ArrayList / LinkedHashMap，见
 * {@code UserDirectoryPortImpl#mutable}。</p>
 */
@JsonIgnoreProperties(value = {"authorities"}, ignoreUnknown = true)
public abstract class UserPrincipalMixin {

    protected UserPrincipalMixin() {
    }
}
