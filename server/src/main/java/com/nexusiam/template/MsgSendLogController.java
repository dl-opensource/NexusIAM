package com.nexusiam.template;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.template.entity.MsgSendLogEntity;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.LocalDateTime;
import java.util.Map;

@Tag(name = "消息发送记录", description = "发送日志查询与统计")
@RestController
@RequestMapping("/api/v1/msg-send-logs")
@RequiredArgsConstructor
public class MsgSendLogController {

    private final SendLogService sendLogService;

    @Operation(summary = "分页查询发送记录",
            description = "返回的 recipient 已脱敏（a***@example.com / 138****8888）；recipient 查询条件走库里的原文，按完整地址仍然能搜到")
    @GetMapping
    public R<PageResult<MsgSendLogEntity>> page(
            @RequestParam(required = false) String channel,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String scene,
            @RequestParam(required = false) String recipient,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime to,
            PageQuery query) {
        return R.ok(sendLogService.page(SecurityUtils.currentTenantId(), channel, status, scene,
                recipient, from, to, query));
    }

    @Operation(summary = "发送统计", description = "按状态、渠道聚合，默认统计最近 7 天")
    @GetMapping("/stats")
    public R<Map<String, Object>> stats(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime from) {
        return R.ok(sendLogService.stats(SecurityUtils.currentTenantId(), from));
    }

    @Operation(summary = "发送记录详情", description = "与列表同一口径：收件人已脱敏")
    @GetMapping("/{id}")
    public R<MsgSendLogEntity> get(@PathVariable Long id) {
        MsgSendLogEntity entity = sendLogService.get(SecurityUtils.currentTenantId(), id);
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "发送记录不存在");
        }
        return R.ok(entity);
    }

    /**
     * 查看某一条发送记录的真实收件人。
     *
     * <p>用 POST 而不是给详情页增加 {@code unmasked=true} 参数：后者会在同一个响应里还原整行数据，
     * 而本接口只返回一个字符串——排查时唯一需要的信息是该邮件的收件人。</p>
     *
     * <p>权限码在 {@code ApiAccessRules} 里显式登记为 {@code notify:read}：按前缀推导，POST 会得到
     * {@code notify:write}，而「查看列表的角色偶尔需要查看一条原文」不应要求写权限。与
     * {@code oidc-tokens/locate} 同一处理方式：动作是读，方法用 POST。</p>
     */
    @Operation(summary = "查看完整收件人（逐条留审计）",
            description = "列表与详情里的收件人已脱敏；这里按记录 id 还原一条真实地址，并写一条 send_log.recipient_revealed 审计")
    @PostMapping("/{id}/reveal-recipient")
    public R<String> revealRecipient(@PathVariable Long id,
                                     @RequestBody(required = false) RevealRecipientRequest request) {
        String recipient = sendLogService.revealRecipient(SecurityUtils.currentTenantId(), id,
                request == null ? null : request.getReason());
        if (recipient == null) {
            // 与详情同一口径：租户不匹配同样归为「不存在」，不暴露其他租户记录 id 的存在性
            throw new BizException(ErrorCode.NOT_FOUND, "发送记录不存在");
        }
        return R.ok(recipient);
    }

    @Data
    public static class RevealRecipientRequest {
        /** 用途说明。可留空；填写后原样进审计明细，用于事后追溯查看该地址的原因。 */
        private String reason;
    }
}
