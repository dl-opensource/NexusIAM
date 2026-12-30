package com.nexusiam.app.provisioning.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 开通投递台账 {@code nxi_app_provisioning_delivery}。
 *
 * <p>这张表是<b>运行产物</b>，没有 {@code deleted} / {@code updated_at}：
 * 台账行要留着回答「当时推了什么、对端回了什么」，因此按保留期物理清理而不是软删。</p>
 */
@Data
@TableName("nxi_app_provisioning_delivery")
public class AppProvisioningDeliveryEntity {

    @TableId(type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private Long appId;
    private String appCode;
    private Long userId;
    private String username;
    private String eventType;

    /** UPSERT / DEACTIVATE / DELETE，见 {@link com.nexusiam.app.provisioning.ProvisioningOperation}。 */
    private String operation;

    private String matchAttribute;
    private String matchValue;
    private String requestMethod;
    private String requestUrl;
    private String requestBody;
    private String remoteId;

    /** PENDING / SUCCESS / FAILED / DEAD / SKIPPED。 */
    private String status;

    private Integer attempts;
    private Integer responseStatus;
    private String responseBody;
    private String errorMessage;
    private Integer durationMs;
    private LocalDateTime nextRetryAt;
    private LocalDateTime lockedUntil;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}
