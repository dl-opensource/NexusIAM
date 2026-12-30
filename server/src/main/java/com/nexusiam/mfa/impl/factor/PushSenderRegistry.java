package com.nexusiam.mfa.impl.factor;

import com.nexusiam.mfa.impl.MfaPolicyService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * 按 provider 选择 {@link PushSender}，找不到具体实现时用通配兜底。
 *
 * <p>启动时校验「对控制台声明的通道」与「已注册的发送实现」严格一致，缺一即启动失败
 * （与 {@code template/sms/SmsSenders.SmsDispatchService} 同一套做法）。理由：存在兜底实现，
 * 缺少这道校验时漏注册一个 Bean 不会在启动期暴露，而表现为策略可保存、挑战可下发、
 * 消息始终收不到，运维只会排查厂商侧。</p>
 */
@Slf4j
@Component
public class PushSenderRegistry {

    private final List<PushSender> senders;

    public PushSenderRegistry(List<PushSender> senders) {
        this.senders = senders == null ? List.of() : senders;
        List<String> missing = MfaPolicyService.supportedPushProviders().stream()
                .filter(provider -> !supports(provider))
                .toList();
        if (!missing.isEmpty()) {
            throw new IllegalStateException("推送通道 " + missing + " 已对控制台声明但没有发送实现。"
                    + "启动期失败优于策略保存成功而下发时静默降级至日志兜底并回报成功");
        }
        log.info("[push] 已注册推送发送实现: {}", registeredProviders());
    }

    /** 准入判定：设备注册与策略保存均据此拒绝没有实现的通道。 */
    public boolean supports(String provider) {
        String code = normalize(provider);
        return code != null && senders.stream()
                .anyMatch(sender -> sender.providers() != null && sender.providers().contains(code));
    }

    private Set<String> registeredProviders() {
        Set<String> codes = new LinkedHashSet<>();
        senders.stream()
                .filter(sender -> sender.providers() != null)
                .flatMap(sender -> sender.providers().stream())
                .sorted()
                .forEach(codes::add);
        return codes;
    }

    private static String normalize(String provider) {
        return provider == null || provider.isBlank() ? null : provider.trim().toUpperCase(Locale.ROOT);
    }

    public PushSender resolve(String provider) {
        String normalized = normalize(provider);
        String code = normalized == null ? InternalPushSender.PROVIDER : normalized;
        Optional<PushSender> exact = senders.stream()
                .filter(sender -> sender.providers() != null && sender.providers().contains(code))
                .max(Comparator.comparingInt(PushSender::order));
        if (exact.isPresent()) {
            return exact.get();
        }
        Optional<PushSender> wildcard = senders.stream()
                .filter(sender -> sender.providers() != null && sender.providers().contains(LoggingPushSender.WILDCARD))
                .max(Comparator.comparingInt(PushSender::order));
        if (wildcard.isPresent()) {
            log.warn("no PushSender for provider {}, falling back to wildcard sender", code);
            return wildcard.get();
        }
        return new LoggingPushSender();
    }
}
