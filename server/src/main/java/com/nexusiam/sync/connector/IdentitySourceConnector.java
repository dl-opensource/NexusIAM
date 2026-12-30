package com.nexusiam.sync.connector;

import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.outbound.OutboundObject;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 身份源连接器契约。新增一种源系统只需实现本接口并注册为 Spring Bean，
 * SyncEngine 通过 {@link ConnectorRegistry} 按 type 查找，无需改动引擎代码。
 */
public interface IdentitySourceConnector {

    /** LDAP / AD / DINGTALK / FEISHU / WECOM / SCIM / CSV / DATABASE，与 nxi_id_source.type 对齐。 */
    String type();

    ConnectorCapabilities capabilities();

    /**
     * 本连接器能处理哪些<b>数据分类</b>（取值来自 {@code SyncConstants.OBJECT_*}），
     * 也就是 {@code nxi_id_source.data_types} 这一列的合法取值集合。
     *
     * <p>它是 {@link #capabilities()} 的一个投影，不是第二份要手工维护的能力声明：默认实现
     * 按「{@code full} 覆盖用户、{@code org} 覆盖组织与用户组织关系、{@code authorization}
     * 覆盖角色 / 权限点 / 角色权限关系」折算。之所以要在能力位之上再立一个概念，是因为
     * 管理员现在需要按分类<b>分开建身份源</b>，界面必须能回答「这个类型到底能不能同步角色」
     * 并把不能的选项禁选掉——直接让界面去读七个布尔位，等于把折算规则复制一份到前端。</p>
     *
     * <p>{@code cfg} 允许为 {@code null}，语义是「不看配置、只问类型」：控制台渲染禁选时
     * 表单里的连接配置往往还没填完，此时只能按类型判定。给了 {@code cfg} 的连接器
     * （目前只有 {@link DatabaseConnector}）应当收窄成「这份配置真的读得到 / 写得了哪几类」，
     * 保存期据此硬拒「勾了角色但一句 roleQuery 都没配」这类必然而然的空跑。</p>
     *
     * <p>返回的集合<b>不</b>参与引擎运行期的阶段闸口。引擎仍然先看能力位、再与
     * {@code data_types} 求交：本方法允许子类返回比能力位更窄的集合，把它当运行期闸口用
     * 会让一份漏配的身份源从「同步得少一点」变成「静默什么都不干」。</p>
     */
    default Set<String> supportedDataTypes(SourceConfig cfg) {
        ConnectorCapabilities caps = capabilities();
        Set<String> types = new LinkedHashSet<>();
        if (caps != null && caps.full()) {
            types.add(SyncConstants.OBJECT_USER);
        }
        if (caps != null && caps.org()) {
            types.add(SyncConstants.OBJECT_ORG);
            types.add(SyncConstants.OBJECT_USER_ORG);
        }
        if (caps != null && caps.authorization()) {
            types.add(SyncConstants.OBJECT_ROLE);
            types.add(SyncConstants.OBJECT_PERMISSION);
            types.add(SyncConstants.OBJECT_ROLE_PERMISSION);
        }
        return types;
    }

    /** 连通性自检，失败抛 {@link ConnectorException}(ID_SOURCE_CONNECT_FAILED)。 */
    void testConnection(SourceConfig cfg);

    PullResult pullFull(SourceConfig cfg, PullCursor cursor);

    PullResult pullIncremental(SourceConfig cfg, Instant since, PullCursor cursor);

    /** 反向推送单个用户，仅在 capabilities().push() 为真时可用。 */
    default void pushUser(SourceConfig cfg, OutboundUser user) {
        throw new ConnectorException(com.nexusiam.common.api.ErrorCode.UNSUPPORTED,
                type() + " 连接器不支持反向推送用户");
    }

    /**
     * 批量反向推送，返回「用户 ID → 失败原因」；不在返回里的用户即推送成功。
     *
     * <p>默认实现逐个调用 {@link #pushUser} 并隔离单条失败——引擎按 {@code failed_count}
     * 把任务判成 PARTIAL，一条坏数据不应使整批推送全部失败。能在一次会话里完成整批的连接器
     * （DATABASE 复用一条连接做批量 UPSERT）应覆写本方法。</p>
     *
     * <p>返回的原因会落进 {@code nxi_sync_log.reason}，因此一律过
     * {@link HttpConnectorSupport#safeMessage} 脱敏。</p>
     *
     * <p>{@link ConnectorException#isFatal()} 为真的异常（连不上源、凭证失效）一律直接重抛：
     * 这类错误下继续逐条调接口只会延长限流时间，且任务会被误报成大量单行失败的
     * PARTIAL，管理员看不到凭证失效这个真因。</p>
     */
    default Map<Long, String> pushUsers(SourceConfig cfg, List<OutboundUser> users) {
        Map<Long, String> failures = new LinkedHashMap<>();
        if (users == null) {
            return failures;
        }
        for (OutboundUser user : users) {
            try {
                pushUser(cfg, user);
            } catch (ConnectorException e) {
                if (e.isFatal()) {
                    throw e;
                }
                failures.put(user.getUserId(), HttpConnectorSupport.safeMessage(e));
            } catch (RuntimeException e) {
                failures.put(user.getUserId(), HttpConnectorSupport.safeMessage(e));
            }
        }
        return failures;
    }

    /**
     * 本身份源当前配置下，本连接器能写出哪些对象类型（{@code SyncConstants.OBJECT_*}）。
     *
     * <p>引擎按这个集合决定跑哪几个出站阶段，因此它必须回答的是「<b>这份配置</b>能不能写」，
     * 而不是「这个连接器类型理论上能不能写」——后者是 {@link ConnectorCapabilities#push()}。
     * 两者分开是因为同一类连接器下，管理员可能只配了用户表：这时组织阶段要整个跳过，
     * 而不是跑一遍然后因为找不到表名把任务判成 FAILED。</p>
     *
     * <p>集合里出现 {@code USER} 表示用户推送有可写目标；缺省返回空集，
     * 即「本连接器不推任何对象」。开启反向推送却拿到空集的连接器应当抛异常而不是返回空：
     * 一次「什么都不推」的 SUCCESS 比一条 FAILED 危险得多。</p>
     */
    default Set<String> pushableObjectTypes(SourceConfig cfg) {
        return Set.of();
    }

    /**
     * 批量推送一类非用户对象，返回「<b>批次下标</b> → 失败原因」；不在返回里的对象即推送成功。
     *
     * <p>键是 {@code objects} 的下标而不是对象自己的 ID：关系类对象（用户组织关系、
     * 角色权限关系）在 IAM 侧的自增 ID 对外部库毫无意义，也不适合当明细里的定位符。
     * 因此连接器<b>不得重排 {@code objects}</b>，引擎按下标回查原对象写明细。</p>
     *
     * <p>返回的原因会落进 {@code nxi_sync_log.reason}，一律过
     * {@link HttpConnectorSupport#safeMessage} 脱敏，与 {@link #pushUsers} 同口径。</p>
     */
    default Map<Integer, String> pushObjects(SourceConfig cfg, String objectType, List<OutboundObject> objects) {
        throw new ConnectorException(com.nexusiam.common.api.ErrorCode.UNSUPPORTED,
                type() + " 连接器不支持推送 " + objectType);
    }

    /** 在源系统删除/注销用户，仅在 capabilities().remoteDelete() 为真时可用。 */
    default void deleteRemoteUser(SourceConfig cfg, String externalId) {
        throw new ConnectorException(com.nexusiam.common.api.ErrorCode.UNSUPPORTED,
                type() + " 连接器不支持在源系统删除用户");
    }
}
