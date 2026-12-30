package com.nexusiam.meta;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 字段目录：把各消费方声明的 IAM 字段词表汇到一处，供控制台下拉框与服务端保存期校验共用。
 *
 * <p>同一份词表同时给前端和后端用，这一点是刻意的。只在前端做下拉，
 * 绕过界面直接调 API 仍然能存进一个后端不认的字段名；只在后端校验，
 * 管理员要等保存失败才知道有哪些名字可用。两边读同一个 provider，才不会各说各话。</p>
 */
@Component
public class IamFieldCatalog {

    private final Map<String, IamFieldProvider> providers;

    public IamFieldCatalog(List<IamFieldProvider> discovered) {
        Map<String, IamFieldProvider> map = new LinkedHashMap<>();
        for (IamFieldProvider provider : discovered) {
            String usage = provider.usage();
            if (usage == null || usage.isBlank()) {
                throw new IllegalStateException("字段目录 provider 必须声明 usage: "
                        + provider.getClass().getName());
            }
            IamFieldProvider previous = map.put(usage, provider);
            if (previous != null) {
                // 两个 provider 声明同一个 usage 时后注册的会覆盖前一个，下拉框候选项随之减少
                // 且不报错，因此启动即失败
                throw new IllegalStateException("字段目录 usage 重复: " + usage + "，由 "
                        + previous.getClass().getName() + " 与 " + provider.getClass().getName() + " 同时声明");
            }
        }
        this.providers = Collections.unmodifiableMap(map);
    }

    /** 已注册的用途标识，顺序即注册顺序。 */
    public Set<String> usages() {
        return providers.keySet();
    }

    /**
     * 取某个用途的候选清单。
     *
     * @throws BizException 用途未注册时报错并列出可用用途 —— 前端拼错 usage
     *                      会得到一个空下拉框，那比一个明确的报错难查得多
     */
    public List<IamFieldOption> options(String usage, Long tenantId) {
        return provider(usage).options(tenantId);
    }

    /** 该用途认得的字段名集合，供服务端保存期校验。 */
    public Set<String> names(String usage, Long tenantId) {
        Set<String> names = new LinkedHashSet<>();
        for (IamFieldOption option : provider(usage).options(tenantId)) {
            if (option.name() != null) {
                names.add(option.name());
            }
        }
        return names;
    }

    /** 保存期校验单个字段名。{@code what} 用于拼错误消息，例如「同步映射目标字段」。 */
    public void requireSupported(String usage, Long tenantId, String name, String what) {
        if (name == null || name.isBlank()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, what + "不能为空");
        }
        Set<String> supported = names(usage, tenantId);
        if (!supported.contains(name.trim())) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    what + " " + name + " 不会被生效，可用取值 " + supported);
        }
    }

    /** 保存期校验一批字段名，一次报出全部非法项，而不是让管理员改一个存一次。 */
    public void requireSupported(String usage, Long tenantId, Collection<String> names, String what) {
        if (names == null || names.isEmpty()) {
            return;
        }
        Set<String> supported = names(usage, tenantId);
        List<String> unknown = names.stream()
                .filter(name -> name == null || name.isBlank() || !supported.contains(name.trim()))
                .map(name -> name == null ? "(空)" : name)
                .distinct()
                .toList();
        if (!unknown.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    what + " " + unknown + " 不会被生效，可用取值 " + supported);
        }
    }

    private IamFieldProvider provider(String usage) {
        IamFieldProvider provider = usage == null ? null : providers.get(usage.trim());
        if (provider == null) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    "未知的字段用途: " + usage + "，可用用途 " + providers.keySet());
        }
        return provider;
    }
}
