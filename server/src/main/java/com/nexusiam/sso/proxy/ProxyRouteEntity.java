package com.nexusiam.sso.proxy;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.FieldStrategy;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableLogic;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 反向代理路由（Forward Auth / OAuth2 Proxy 兼容模式的授权单元）。
 *
 * <p>一条记录描述「某个 host 下某个路径前缀由 NexusIAM 守护，并要求主体满足什么条件」。
 * 网关（Nginx {@code auth_request} / Traefik {@code forwardAuth} / Envoy {@code ext_authz}）
 * 把每个被代理的请求以子请求形式发到 {@code /forward-auth/verify}，NexusIAM 依据本表做判定。</p>
 *
 * <p><b>本实体只是判定元数据，不是反向代理配置。</b>{@code upstreamUrl} 与 {@code stripPath}
 * 是给运维和网关配置生成器（{@code /forward-auth/deploy-hints}）参考用的描述信息，
 * NexusIAM 自己<b>不会</b>把流量转发到 {@code upstreamUrl}——真正的转发永远由网关完成。</p>
 *
 * <p>下面标了 {@code updateStrategy = ALWAYS} 的七列都是「留空 = 清空」语义：全局配的是
 * {@code update-strategy: not_null}，{@code updateById} 会直接跳过值为 null 的列，
 * 而 {@code ProxyRouteService.apply} 用 null 表达「管理员清空了该字段」。
 * 不标 ALWAYS 时，界面上把关联应用 / 要求角色 / 白名单清空再保存会得到一次成功的响应，
 * 库里的旧值却保持不变——路由继续按旧白名单放行，且没有任何位置能看出这次编辑未生效。
 * {@code sessionTtlSeconds} 不在其列，因为 {@code validateTtl} 对 null 会回落成默认值，永远写不出 null。</p>
 */
@Data
@TableName("nxi_proxy_route")
public class ProxyRouteEntity {

    /** FORWARD_AUTH：网关子请求鉴权（Nginx auth_request / Traefik forwardAuth / Envoy ext_authz） */
    public static final String MODE_FORWARD_AUTH = "FORWARD_AUTH";
    /** OAUTH2_PROXY：暴露 oauth2-proxy 兼容端点（/oauth2/auth、/oauth2/start、/oauth2/callback） */
    public static final String MODE_OAUTH2_PROXY = "OAUTH2_PROXY";

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";

    public static final int DEFAULT_SESSION_TTL_SECONDS = 28800;

    @TableId(type = IdType.AUTO)
    private Long id;

    private Long tenantId;

    /** 路由名称，租户内唯一 */
    private String name;

    /** FORWARD_AUTH / OAUTH2_PROXY */
    private String mode;

    /** 受保护路径前缀，必须以 / 开头；命中时按最长前缀优先 */
    private String matchPathPrefix;

    /** 受保护主机名；为空表示匹配任意 host */
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private String matchHost;

    /** OAUTH2_PROXY 模式下的后端地址，仅供网关配置生成与运维排查使用 */
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private String upstreamUrl;

    /** 关联应用，决定该路由归属哪个应用的授权策略 */
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private Long appId;

    /** 逗号分隔的 scope 白名单，空表示不限制 */
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private String requiredScopes;

    /** 逗号分隔的角色码白名单，空表示不限制；非空时「任一命中」即放行 */
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private String requiredRoles;

    /** 会话 Cookie 域，供网关配置生成参考 */
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private String cookieDomain;

    /** 会话有效期（秒），供网关配置生成参考 */
    private Integer sessionTtlSeconds;

    /** 1 = 判定通过时向上游注入 X-Auth-Request-* 用户头 */
    private Integer passUserHeaders;

    /** JSON：{"自定义头名": "UserPrincipal 字段码"}，判定通过时额外注入 */
    @TableField(updateStrategy = FieldStrategy.ALWAYS)
    private String headerMappings;

    /** 1 = 网关侧需要剥掉 matchPathPrefix（仅供网关配置生成参考） */
    private Integer stripPath;

    /** ACTIVE / DISABLED */
    private String status;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;

    @TableField(fill = FieldFill.INSERT_UPDATE)
    private LocalDateTime updatedAt;

    @TableLogic
    private Integer deleted;

    public boolean isOauth2ProxyMode() {
        return MODE_OAUTH2_PROXY.equalsIgnoreCase(mode);
    }

    public boolean isActive() {
        return STATUS_ACTIVE.equalsIgnoreCase(status);
    }

    public boolean isPassUserHeaders() {
        return passUserHeaders == null || passUserHeaders != 0;
    }

    public boolean isStripPath() {
        return stripPath != null && stripPath != 0;
    }
}
