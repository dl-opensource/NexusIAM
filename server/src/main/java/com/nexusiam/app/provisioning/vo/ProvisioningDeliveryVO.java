package com.nexusiam.app.provisioning.vo;

import com.nexusiam.app.provisioning.entity.AppProvisioningDeliveryEntity;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * 开通投递日志的一行。
 *
 * <p><b>没有凭据字段，也不该有。</b>下游地址、用户名、请求体都在这里，而 {@code bearerToken}
 * 只出现在出站请求头里 —— 台账是「给管理员看发生了什么」的页面，不是第二个凭据存放点。</p>
 *
 * <p>列表接口不返回 {@code requestBody}：它是整份 SCIM 载荷（姓名、邮箱、手机号），
 * 一页 20 行就是 20 份个人信息的快照。要看它得单独打开一条记录的详情。</p>
 */
@Data
@Schema(description = "应用开通投递记录")
public class ProvisioningDeliveryVO {

    private Long id;
    private Long appId;
    private String appCode;
    private Long userId;
    private String username;
    /** 触发这次投递的身份事件；手工全量同步为 null。 */
    private String eventType;
    /** UPSERT / DEACTIVATE / DELETE */
    private String operation;
    private String matchAttribute;
    private String matchValue;
    private String requestMethod;
    private String requestUrl;
    private String remoteId;
    /** PENDING / SUCCESS / FAILED / DEAD / SKIPPED */
    private String status;
    private Integer attempts;
    private Integer responseStatus;
    private String responseBody;
    private String errorMessage;
    private Integer durationMs;
    private LocalDateTime nextRetryAt;
    private LocalDateTime createdAt;
    /** 仅详情接口返回。 */
    private String requestBody;

    public static ProvisioningDeliveryVO from(AppProvisioningDeliveryEntity entity) {
        return from(entity, false);
    }

    public static ProvisioningDeliveryVO detail(AppProvisioningDeliveryEntity entity) {
        return from(entity, true);
    }

    private static ProvisioningDeliveryVO from(AppProvisioningDeliveryEntity entity, boolean withBody) {
        if (entity == null) {
            return null;
        }
        ProvisioningDeliveryVO vo = new ProvisioningDeliveryVO();
        vo.setId(entity.getId());
        vo.setAppId(entity.getAppId());
        vo.setAppCode(entity.getAppCode());
        vo.setUserId(entity.getUserId());
        vo.setUsername(entity.getUsername());
        vo.setEventType(entity.getEventType());
        vo.setOperation(entity.getOperation());
        vo.setMatchAttribute(entity.getMatchAttribute());
        vo.setMatchValue(entity.getMatchValue());
        vo.setRequestMethod(entity.getRequestMethod());
        vo.setRequestUrl(entity.getRequestUrl());
        vo.setRemoteId(entity.getRemoteId());
        vo.setStatus(entity.getStatus());
        vo.setAttempts(entity.getAttempts());
        vo.setResponseStatus(entity.getResponseStatus());
        vo.setResponseBody(entity.getResponseBody());
        vo.setErrorMessage(entity.getErrorMessage());
        vo.setDurationMs(entity.getDurationMs());
        vo.setNextRetryAt(entity.getNextRetryAt());
        vo.setCreatedAt(entity.getCreatedAt());
        vo.setRequestBody(withBody ? entity.getRequestBody() : null);
        return vo;
    }
}
