package com.nexusiam.sync.connector;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * 连接器注册表。Spring 启动时收集所有 {@link IdentitySourceConnector} Bean，按 type 建立索引。
 */
@Slf4j
@Component
public class ConnectorRegistry {

    private final Map<String, IdentitySourceConnector> connectors = new LinkedHashMap<>();

    public ConnectorRegistry(List<IdentitySourceConnector> beans) {
        for (IdentitySourceConnector connector : beans) {
            String type = connector.type() == null ? "" : connector.type().toUpperCase();
            IdentitySourceConnector previous = connectors.put(type, connector);
            if (previous != null) {
                log.warn("身份源连接器 {} 被 {} 覆盖", type, connector.getClass().getSimpleName());
            }
        }
        log.info("已注册身份源连接器: {}", connectors.keySet());
    }

    public Optional<IdentitySourceConnector> find(String type) {
        if (type == null || type.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(connectors.get(type.trim().toUpperCase()));
    }

    public IdentitySourceConnector require(String type) {
        return find(type).orElseThrow(() -> new BizException(ErrorCode.UNSUPPORTED,
                "不支持的身份源类型: " + type));
    }

    public boolean supports(String type) {
        return find(type).isPresent();
    }

    public Collection<String> supportedTypes() {
        return connectors.keySet();
    }
}
