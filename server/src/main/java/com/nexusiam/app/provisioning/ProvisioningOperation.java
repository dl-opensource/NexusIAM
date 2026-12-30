package com.nexusiam.app.provisioning;

/**
 * 一次开通投递的意图。取值直接落 {@code nxi_app_provisioning_delivery.operation}，
 * 所以顺序与拼写都是持久化契约，改名要一并改历史数据。
 *
 * <p>三者的区别是<b>下游应该发生什么</b>，而不是用了哪个 HTTP 方法：</p>
 * <ul>
 *   <li>{@link #UPSERT}：账号应该存在，且属性（含 {@code active}）与 IAM 一致。
 *       先用 {@code filter} 查重，查到 {@code PUT} 全量覆盖，查不到 {@code POST}；</li>
 *   <li>{@link #DEACTIVATE}：账号应该存在但被禁用（{@code active=false}）。同样先查重，
 *       查不到就<b>不建号</b>——从一个从未建过号的用户"停用"出一个禁用账号没有意义；</li>
 *   <li>{@link #DELETE}：账号应该被删掉。查不到或对方回 404 都算成功。</li>
 * </ul>
 */
public enum ProvisioningOperation {

    UPSERT,
    DEACTIVATE,
    DELETE;

    /** 未知取值按 UPSERT 处理：重复投递优于永久跳过一条可纠正状态的记录。 */
    public static ProvisioningOperation parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return UPSERT;
        }
        for (ProvisioningOperation operation : values()) {
            if (operation.name().equalsIgnoreCase(raw.trim())) {
                return operation;
            }
        }
        return UPSERT;
    }
}
