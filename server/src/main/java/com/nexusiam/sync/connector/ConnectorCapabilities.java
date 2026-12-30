package com.nexusiam.sync.connector;

/**
 * 连接器能力声明。SyncEngine 据此决定能否执行增量、反向推送、远端删除与授权主数据同步。
 *
 * <p>刻意不提供静态工厂：8 个连接器一律直接构造本 record，位置化的布尔参数由编译器逐个清点。
 * 加一个维度就是 8 处编译错误，而不是「新连接器忘了继承某个工厂的默认值」。</p>
 *
 * @param full          支持全量拉取
 * @param incremental   支持基于水位的增量拉取
 * @param org           能拉取组织树
 * @param authorization 能拉取角色、权限点与角色权限关系
 * @param push          支持把 IAM 侧变更反向推送到源系统
 * @param remoteDelete  支持在源系统删除/注销账号
 * @param paging        拉取过程分页
 */
public record ConnectorCapabilities(boolean full,
                                    boolean incremental,
                                    boolean org,
                                    boolean authorization,
                                    boolean push,
                                    boolean remoteDelete,
                                    boolean paging) {
}
