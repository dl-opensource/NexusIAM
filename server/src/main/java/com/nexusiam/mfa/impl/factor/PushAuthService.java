package com.nexusiam.mfa.impl.factor;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.crypto.DataCryptoService;
import com.nexusiam.mfa.impl.MfaFactors;
import com.nexusiam.mfa.impl.MfaPolicyService;
import com.nexusiam.mfa.impl.MfaProperties;
import com.nexusiam.mfa.impl.RedisKeys;
import com.nexusiam.mfa.impl.entity.PushChallengeEntity;
import com.nexusiam.mfa.impl.entity.PushDeviceEntity;
import com.nexusiam.mfa.impl.mapper.PushChallengeMapper;
import com.nexusiam.mfa.impl.mapper.PushDeviceMapper;
import com.nexusiam.mfa.spi.MfaPort;
import lombok.Builder;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 推送认证。支持数字匹配防推送轰炸，INTERNAL provider 由前端轮询挑战状态，
 * 外部 provider 走可插拔 PushSender。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PushAuthService {

    private static final String STATUS_ACTIVE = "ACTIVE";

    private final PushDeviceMapper pushDeviceMapper;
    private final PushChallengeMapper pushChallengeMapper;
    private final DataCryptoService dataCryptoService;
    private final MfaProperties mfaProperties;
    private final PushSenderRegistry pushSenderRegistry;
    private final StringRedisTemplate redis;

    @Value("${nexusiam.base-url:http://localhost:8080}")
    private String baseUrl;

    @Data
    @Builder
    public static class PushDeviceForm {
        private String deviceName;
        private String platform;
        private String pushToken;
        private String provider;
        private Map<String, Object> channelConfig;
    }

    public PushDeviceEntity registerDevice(long tenantId, long userId, PushDeviceForm form) {
        String provider = form.getProvider() == null || form.getProvider().isBlank()
                ? InternalPushSender.PROVIDER : form.getProvider().trim().toUpperCase();
        // 注册时即拒绝没有实现的通道。若等到登录时才报下发失败，用户已被锁定，
        // 且库里多出一行永远不可用的设备。
        if (!pushSenderRegistry.supports(provider)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "不支持的推送通道: " + provider + "，当前可选 " + MfaPolicyService.supportedPushProviders());
        }
        // 企业 IM 通道的收件人 userid 走 pushToken 列、应用凭据（appKey/appSecret、corpId/corpSecret、
        // agentId）走 channelConfig，两个都不能空。
        if (ImPushSenders.DECLARED_PROVIDERS.contains(provider)) {
            if (form.getPushToken() == null || form.getPushToken().isBlank()) {
                throw new BizException(ErrorCode.VALIDATION_FAILED,
                        provider + " 推送通道的 pushToken 要填收件人在该厂商里的 userid，否则不知道发给谁");
            }
            if (form.getChannelConfig() == null || form.getChannelConfig().isEmpty()) {
                throw new BizException(ErrorCode.VALIDATION_FAILED,
                        provider + " 推送通道必须提供 channelConfig（应用凭据与 agentId），否则无法下发");
            }
        }
        PushDeviceEntity entity = new PushDeviceEntity();
        entity.setTenantId(tenantId);
        entity.setUserId(userId);
        entity.setDeviceName(form.getDeviceName() == null || form.getDeviceName().isBlank()
                ? provider + " 设备" : form.getDeviceName());
        entity.setPlatform(form.getPlatform());
        entity.setProvider(provider);
        if (form.getPushToken() != null && !form.getPushToken().isBlank()) {
            entity.setPushTokenCipher(dataCryptoService.encrypt(tenantId, form.getPushToken()));
        }
        entity.setChannelConfig(form.getChannelConfig() == null ? null : JsonUtils.toJson(form.getChannelConfig()));
        entity.setStatus(STATUS_ACTIVE);
        pushDeviceMapper.insert(entity);
        return entity;
    }

    public List<PushDeviceEntity> listDevices(long tenantId, long userId) {
        return pushDeviceMapper.selectList(new LambdaQueryWrapper<PushDeviceEntity>()
                .eq(PushDeviceEntity::getTenantId, tenantId)
                .eq(PushDeviceEntity::getUserId, userId)
                .eq(PushDeviceEntity::getStatus, STATUS_ACTIVE)
                .orderByDesc(PushDeviceEntity::getId));
    }

    public int countDevices(long tenantId, long userId) {
        return listDevices(tenantId, userId).size();
    }

    public void removeDevice(long tenantId, long userId, Long deviceId) {
        PushDeviceEntity entity = pushDeviceMapper.selectOne(new LambdaQueryWrapper<PushDeviceEntity>()
                .eq(PushDeviceEntity::getId, deviceId)
                .eq(PushDeviceEntity::getTenantId, tenantId)
                .eq(PushDeviceEntity::getUserId, userId)
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "推送设备不存在");
        }
        pushDeviceMapper.deleteById(entity.getId());
    }

    public MfaPort.MfaChallenge issueChallenge(long tenantId, long userId, Long deviceId,
                                               String sessionId, String appName,
                                               String ip, String geoLocation, String deviceName,
                                               String browser, String relatedEventId) {
        List<PushDeviceEntity> devices = listDevices(tenantId, userId);
        if (devices.isEmpty()) {
            throw new BizException(ErrorCode.MFA_FAILED, "尚未注册推送认证设备");
        }
        PushDeviceEntity target = deviceId == null ? devices.get(0)
                : devices.stream().filter(d -> d.getId().equals(deviceId)).findFirst()
                .orElseThrow(() -> new BizException(ErrorCode.NOT_FOUND, "推送设备不存在或已停用"));

        String challengeId = CodecUtils.uuid();
        Integer numberMatching = mfaProperties.getPush().isNumberMatching() ? randomTwoDigit() : null;
        LocalDateTime expireAt = LocalDateTime.now().plusSeconds(mfaProperties.getPush().getTtlSeconds());

        Map<String, Object> context = new LinkedHashMap<>();
        context.put("sessionId", sessionId);
        context.put("appName", appName == null ? "NexusIAM" : appName);
        context.put("ip", ip);
        context.put("geoLocation", geoLocation);
        context.put("deviceName", deviceName);
        context.put("browser", browser);
        context.put("requestedAt", LocalDateTime.now().toString());

        PushChallengeEntity entity = new PushChallengeEntity();
        entity.setTenantId(tenantId);
        entity.setUserId(userId);
        entity.setPushDeviceId(target.getId());
        entity.setChallengeId(challengeId);
        entity.setNumberMatching(numberMatching);
        entity.setContext(JsonUtils.toJson(context));
        entity.setStatus(PushChallengeEntity.STATUS_PENDING);
        entity.setExpireAt(expireAt);
        pushChallengeMapper.insert(entity);

        Map<String, String> mirror = new LinkedHashMap<>();
        mirror.put("challengeId", challengeId);
        mirror.put("tenantId", String.valueOf(tenantId));
        mirror.put("userId", String.valueOf(userId));
        mirror.put("pushDeviceId", String.valueOf(target.getId()));
        mirror.put("status", PushChallengeEntity.STATUS_PENDING);
        if (numberMatching != null) {
            mirror.put("numberMatching", String.valueOf(numberMatching));
        }
        if (sessionId != null) {
            mirror.put("sessionId", sessionId);
        }
        redis.opsForHash().putAll(RedisKeys.pushChallenge(challengeId), mirror);
        redis.expire(RedisKeys.pushChallenge(challengeId),
                Duration.ofSeconds(mfaProperties.getPush().getTtlSeconds() + 30L));

        boolean numberMatchingEnabled = numberMatching != null;
        String body = numberMatchingEnabled
                ? "请在 App 中输入登录页显示的数字 " + numberMatching + " 完成验证"
                : "有人正在尝试登录你的账号，若非本人操作请拒绝";
        PushSender.PushMessage message = PushSender.PushMessage.builder()
                .tenantId(tenantId)
                .userId(userId)
                .pushDeviceId(target.getId())
                .deviceName(target.getDeviceName())
                .platform(target.getPlatform())
                .provider(target.getProvider())
                .pushToken(target.getPushTokenCipher() == null ? null
                        : dataCryptoService.decrypt(target.getPushTokenCipher()))
                .channelConfig(target.getChannelConfig())
                .challengeId(challengeId)
                .title("NexusIAM 登录确认" + (appName == null ? "" : " - " + appName))
                .body(body)
                .numberMatching(numberMatching)
                .context(JsonUtils.toJson(context))
                .expireAt(expireAt)
                .actionUrl(baseUrl + "/mfa/push/approve?challengeId=" + challengeId)
                .build();
        boolean sent;
        String reason = null;
        try {
            sent = pushSenderRegistry.resolve(target.getProvider()).send(message);
        } catch (BizException e) {
            // 发送器抛出的 BizException 消息是脱敏后的失败原因，必须原样传给调用方：
            // 捕获后只返回通用提示，运维无法判断应补全 appKey 还是排查厂商侧
            log.warn("push send failed for challenge {}: {}", challengeId, e.getMessage());
            sent = false;
            reason = e.getMessage();
        } catch (RuntimeException e) {
            // 其余异常的消息可能带着厂商回显或 HTTP 客户端的完整 URL——钉钉与企业微信把
            // access_token 放在 query 上，只落日志，不外传
            log.warn("push send failed for challenge {}: {}", challengeId, e.getMessage());
            sent = false;
        }
        if (!sent) {
            // 未下发的挑战不得保持 PENDING：否则前端轮询仍可见并批准它，
            // 与刚返回给用户的「下发失败」矛盾
            if (entity.getId() != null) {
                markStatus(entity, PushChallengeEntity.STATUS_EXPIRED);
            }
            throw new BizException(ErrorCode.OTP_SEND_FAILED, reason == null || reason.isBlank()
                    ? "推送下发失败，请稍后重试或改用其他验证方式"
                    : "推送下发失败：" + reason);
        }

        return MfaPort.MfaChallenge.builder()
                .challengeId(challengeId)
                .factor(MfaFactors.PUSH)
                .channel("PUSH:" + target.getProvider())
                .maskedTarget(target.getDeviceName())
                .expiresInSeconds(mfaProperties.getPush().getTtlSeconds())
                .resendAfterSeconds(10)
                .numberMatching(numberMatchingEnabled ? numberMatching : null)
                .message(numberMatchingEnabled ? "推送已下发，请在设备上输入数字 " + numberMatching : "推送已下发，请在设备上确认")
                .build();
    }

    public List<PushChallengeEntity> listPending(long tenantId, long userId) {
        List<PushChallengeEntity> pending = pushChallengeMapper.selectList(new LambdaQueryWrapper<PushChallengeEntity>()
                .eq(PushChallengeEntity::getTenantId, tenantId)
                .eq(PushChallengeEntity::getUserId, userId)
                .eq(PushChallengeEntity::getStatus, PushChallengeEntity.STATUS_PENDING)
                .orderByDesc(PushChallengeEntity::getId)
                .last("LIMIT 50"));
        List<PushChallengeEntity> alive = new ArrayList<>();
        LocalDateTime now = LocalDateTime.now();
        for (PushChallengeEntity entity : pending) {
            if (entity.getExpireAt() != null && entity.getExpireAt().isBefore(now)) {
                markStatus(entity, PushChallengeEntity.STATUS_EXPIRED);
            } else {
                alive.add(entity);
            }
        }
        return alive;
    }

    /** 用户在「我的设备」里批准。numberMatching 非空时必须匹配。 */
    public PushChallengeEntity approve(long tenantId, long userId, String challengeId, Integer numberMatching) {
        return respond(tenantId, userId, challengeId, PushChallengeEntity.STATUS_APPROVED, numberMatching);
    }

    public PushChallengeEntity deny(long tenantId, long userId, String challengeId) {
        return respond(tenantId, userId, challengeId, PushChallengeEntity.STATUS_DENIED, null);
    }

    private PushChallengeEntity respond(long tenantId, long userId, String challengeId,
                                        String status, Integer numberMatching) {
        PushChallengeEntity entity = pushChallengeMapper.selectOne(new LambdaQueryWrapper<PushChallengeEntity>()
                .eq(PushChallengeEntity::getChallengeId, challengeId)
                .eq(PushChallengeEntity::getTenantId, tenantId)
                .eq(PushChallengeEntity::getUserId, userId)
                .last("LIMIT 1"));
        if (entity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "推送挑战不存在");
        }
        if (entity.getExpireAt() != null && entity.getExpireAt().isBefore(LocalDateTime.now())) {
            markStatus(entity, PushChallengeEntity.STATUS_EXPIRED);
            throw new BizException(ErrorCode.OTP_INVALID, "推送挑战已过期");
        }
        if (!PushChallengeEntity.STATUS_PENDING.equals(entity.getStatus())) {
            throw new BizException(ErrorCode.OPERATION_NOT_ALLOWED, "推送挑战已被处理：" + entity.getStatus());
        }
        if (PushChallengeEntity.STATUS_APPROVED.equals(status)
                && entity.getNumberMatching() != null
                && (numberMatching == null || !entity.getNumberMatching().equals(numberMatching))) {
            throw new BizException(ErrorCode.MFA_FAILED, "数字不匹配，请核对登录页显示的数字");
        }
        markStatus(entity, status);
        return entity;
    }

    private void markStatus(PushChallengeEntity entity, String status) {
        PushChallengeEntity update = new PushChallengeEntity();
        update.setId(entity.getId());
        update.setStatus(status);
        update.setRespondedAt(LocalDateTime.now());
        pushChallengeMapper.updateById(update);
        entity.setStatus(status);
        entity.setRespondedAt(update.getRespondedAt());
        redis.opsForHash().put(RedisKeys.pushChallenge(entity.getChallengeId()), "status", status);
    }

    public PushChallengeEntity find(String challengeId) {
        return pushChallengeMapper.selectOne(new LambdaQueryWrapper<PushChallengeEntity>()
                .eq(PushChallengeEntity::getChallengeId, challengeId)
                .last("LIMIT 1"));
    }

    /** 前端轮询用：优先读 Redis 镜像，回落到数据库。 */
    public String pollStatus(String challengeId) {
        Object cached = redis.opsForHash().get(RedisKeys.pushChallenge(challengeId), "status");
        if (cached != null) {
            return String.valueOf(cached);
        }
        PushChallengeEntity entity = find(challengeId);
        if (entity == null) {
            return "NOT_FOUND";
        }
        if (PushChallengeEntity.STATUS_PENDING.equals(entity.getStatus())
                && entity.getExpireAt() != null && entity.getExpireAt().isBefore(LocalDateTime.now())) {
            markStatus(entity, PushChallengeEntity.STATUS_EXPIRED);
        }
        return entity.getStatus();
    }

    /** MFA 校验入口：挑战必须已 APPROVED 且属于该用户，且只能兑换一次。 */
    public boolean verify(long tenantId, long userId, String challengeId) {
        PushChallengeEntity entity = find(challengeId);
        if (entity == null) {
            return false;
        }
        if (!entity.getTenantId().equals(tenantId) || !entity.getUserId().equals(userId)) {
            return false;
        }
        if (entity.getExpireAt() != null && entity.getExpireAt().isBefore(LocalDateTime.now())) {
            markStatus(entity, PushChallengeEntity.STATUS_EXPIRED);
            return false;
        }
        if (!PushChallengeEntity.STATUS_APPROVED.equals(entity.getStatus())) {
            return false;
        }
        Boolean claimed = redis.opsForValue().setIfAbsent(
                RedisKeys.pushChallenge(challengeId) + ":consumed", "1", Duration.ofHours(2));
        if (!Boolean.TRUE.equals(claimed)) {
            log.warn("push challenge {} already consumed", challengeId);
            return false;
        }
        pushDeviceMapper.updateById(touchDevice(entity.getPushDeviceId()));
        return true;
    }

    private Integer randomTwoDigit() {
        byte[] random = CodecUtils.randomBytes(2);
        int value = 10 + (((random[0] & 0xFF) * 256 + (random[1] & 0xFF)) % 90);
        return value;
    }

    private PushDeviceEntity touchDevice(Long deviceId) {
        PushDeviceEntity update = new PushDeviceEntity();
        update.setId(deviceId);
        update.setLastUsedAt(LocalDateTime.now());
        return update;
    }

    public int expireStale() {
        List<PushChallengeEntity> stale = pushChallengeMapper.selectList(new LambdaQueryWrapper<PushChallengeEntity>()
                .eq(PushChallengeEntity::getStatus, PushChallengeEntity.STATUS_PENDING)
                .lt(PushChallengeEntity::getExpireAt, LocalDateTime.now())
                .last("LIMIT 500"));
        for (PushChallengeEntity entity : stale) {
            markStatus(entity, PushChallengeEntity.STATUS_EXPIRED);
        }
        return stale.size();
    }
}
