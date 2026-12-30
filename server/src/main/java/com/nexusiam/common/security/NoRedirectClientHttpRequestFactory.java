package com.nexusiam.common.security;

import org.springframework.http.client.SimpleClientHttpRequestFactory;

import java.io.IOException;
import java.net.HttpURLConnection;

/**
 * 关闭 JDK 的自动重定向。
 *
 * <p>{@code SimpleClientHttpRequestFactory} 自动跟随同协议的 301/302/307，中间跳对调用方
 * 完全不可见；而出站地址守卫只在入口对第一个 URL 生效，因此上游返回
 * {@code Location: http://169.254.169.254/} 即可绕过检查，且启用守卫与未启用守卫的表现相同。</p>
 *
 * <p>关闭自动跟随后，跳转由 {@link OutboundRedirects} 判定，调用方<b>每一跳重新执行守卫</b>
 * 再显式跟随。联邦链路（{@code FederationHttpClient}）与同步链路
 * （{@code HttpConnectorSupport}）都使用本类：传输层出现分支会使安全边界强度随之不同。</p>
 *
 * <p>必须使用本子类：Spring 6.2 的 {@code SimpleClientHttpRequestFactory} 未提供
 * {@code setInstanceFollowRedirects} 一类开关（已用 javap 核对），也无法从外部改变该行为。</p>
 */
public class NoRedirectClientHttpRequestFactory extends SimpleClientHttpRequestFactory {

    @Override
    protected void prepareConnection(HttpURLConnection connection, String httpMethod) throws IOException {
        super.prepareConnection(connection, httpMethod);
        connection.setInstanceFollowRedirects(false);
    }
}
