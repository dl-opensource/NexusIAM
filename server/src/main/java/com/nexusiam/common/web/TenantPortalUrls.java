package com.nexusiam.common.web;

import com.nexusiam.common.tenant.TenantResolver;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Optional;
import java.util.regex.Pattern;

/**
 * 拼接回到指定租户门户的绝对地址：{@code {nexusiam.base-url}/t/{租户编码}/...}。
 *
 * <p>邮件链接由后端使用部署期的全局 {@code nexusiam.base-url} 拼接。不带租户归属时前端
 * {@code tenantCode()} 为 null、不设 {@code X-Tenant-Code}，{@code TenantResolveFilter} 回落默认
 * 租户，{@code LoginOrchestrator} 在默认租户上执行严格 {@code findByLoginId}，其它租户的用户打开
 * 魔法链接 / 重置口令链接会得到「用户不存在」。
 *
 * <p>采用路径前缀而非 {@code ?tenant=}：后者仅用于地址在部署期已固定、无法拼入路径的
 * {@code nexusiam.frontend.login-url}；{@code /t/{code}} 是 {@code BrowserRouter} 的 basename，
 * 刷新、后退、复制地址均保留租户上下文，而 {@code ?tenant=} 丢失参数即回退默认租户。
 * 不跟随租户自定义域名：域名校验通过不表示证书已签发、网关已配置 TLS 与路由，指向未开通的域名
 * 只会得到浏览器错误页且后端无信号。
 *
 * <p>回落口径：平台租户（{@code tenant_id = 0}）、解析不到的 id、缺失或非 URL 安全的编码一律回落
 * {@link #base()}（不带前缀的链接），缺少租户信号优于发出不可访问的链接。<b>刻意不判断租户状态</b>：
 * 挂起 / 到期的租户仍生成带前缀的链接，由过滤器给出不可用或已到期提示；跳过前缀会使链接可访问、
 * 登录成功，但用户落在其它租户的数据中。</p>
 */
@Component
public class TenantPortalUrls {

    /**
     * 与 {@code TenantSaveRequest.code} 的 {@code @Pattern} 同口径，另加 {@code VARCHAR(64)} 的长度
     * 上限：只放行「放进 URL 路径不转义也不改变含义」的字符。编码是历史数据、也可能被直接改库，
     * 放进 {@code ../} 或 {@code %} 会拼出另一条 URL，因此这里独立校验一次。
     */
    private static final Pattern URL_SAFE_CODE = Pattern.compile("[a-z0-9][a-z0-9-]*");

    private static final int MAX_CODE_LENGTH = 64;

    private final Optional<TenantResolver> tenantResolver;
    private final String baseUrl;

    public TenantPortalUrls(Optional<TenantResolver> tenantResolver,
                            @Value("${nexusiam.base-url:http://localhost:8080}") String baseUrl) {
        this.tenantResolver = tenantResolver;
        // 只在这里归一化一次尾斜杠，避免各调用点各自 replaceAll("/+$", "") 时漏掉
        this.baseUrl = baseUrl == null ? "" : baseUrl.replaceAll("/+$", "");
    }

    /** 部署根地址，不含尾斜杠。 */
    public String base() {
        return baseUrl;
    }

    /**
     * 租户门户根地址：{@code {base}/t/{code}}。
     *
     * @param tenantId 物理租户 id；{@code null} / 非正数 / 解析不到时回落 {@link #base()}
     */
    public String portalBase(Long tenantId) {
        return base() + tenantPath(tenantId);
    }

    /**
     * 按已知编码拼门户根地址，供已持有编码的调用方使用（{@code TenantService} 渲染列表时不必为
     * 一页租户各查一次解析器）。
     *
     * @param code 租户编码；空白、超长或含 URL 不安全字符时回落 {@link #base()}
     */
    public String portalBase(String code) {
        return base() + tenantPath(code);
    }

    /**
     * 只有路径前缀那一段：{@code /t/{code}}，没有租户归属时是<b>空串</b>。回落口径与
     * {@link #portalBase(Long)} 一致（平台租户、解析不到的 id、未提供解析器均返回空串），只是不预先拼接
     * 基址，供基址不在 {@code nexusiam.base-url} 下的调用方使用
     * （见 {@link #link(String, Long, String)}）。两条路径必须对同一租户给出相同前缀。
     */
    public String tenantPath(Long tenantId) {
        if (tenantId == null || tenantId <= 0 || tenantResolver.isEmpty()) {
            return "";
        }
        return tenantResolver.get().resolveById(tenantId)
                // 解析不到表示该 id 当前没有对应租户：不拼接必然返回 404 的前缀
                .map(info -> tenantPath(info.code()))
                .orElse("");
    }

    /** 按已知编码给前缀；空白、超长或含 URL 不安全字符时是空串。 */
    public String tenantPath(String code) {
        if (code == null) {
            return "";
        }
        String trimmed = code.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_CODE_LENGTH || !URL_SAFE_CODE.matcher(trimmed).matches()) {
            return "";
        }
        return TenantResolveFilter.PATH_TENANT_PREFIX + trimmed;
    }

    /**
     * 一条带租户归属的绝对链接。
     *
     * @param tenantId 物理租户 id
     * @param path     门户内路径，可带查询串；缺前导斜杠时自动补
     */
    public String link(Long tenantId, String path) {
        return link(base(), tenantId, path);
    }

    /**
     * 在<b>指定基址</b>上拼一条带租户归属的链接。
     *
     * <p>注册验证码链接与欢迎信指向前端门户，其地址配在 {@code nexusiam.frontend.console-url} 上，
     * 前后端分离部署时与 {@code nexusiam.base-url} 不同源。基址跟着配置走，但「该不该带
     * {@code /t/{code}}、编码能不能进路径」的判定复用同一实现，保证注册邮件与找回口令邮件对同一
     * 租户结论一致。</p>
     *
     * @param base     页址基址，尾斜杠会被剔掉；{@code null} 按空串处理
     * @param tenantId 物理租户 id；没有归属时退化成 {@code base + path}
     * @param path     页内路径，可带查询串；缺前导斜杠时自动补
     */
    public String link(String base, Long tenantId, String path) {
        String portalBase = normalize(base) + tenantPath(tenantId);
        if (path == null || path.isEmpty()) {
            return portalBase;
        }
        char first = path.charAt(0);
        // 以 ? 开头视作「只有查询串」：配置出来的路径为空时不要拼出 /?token=... 这种双斜杠路径
        return first == '/' || first == '?' ? portalBase + path : portalBase + "/" + path;
    }

    private static String normalize(String value) {
        return value == null ? "" : value.trim().replaceAll("/+$", "");
    }
}
