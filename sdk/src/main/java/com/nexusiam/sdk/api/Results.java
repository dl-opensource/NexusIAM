package com.nexusiam.sdk.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.nexusiam.sdk.exception.NexusIamTransportException;

import java.util.ArrayList;
import java.util.List;

/**
 * 从 {@code {id: ...}} / {@code {orgIds: [...]}} 这类简单 data 里取值的工具。
 *
 * <p>仅处理服务端将结果置于对象而非直接返回标量的情形，不做容错补位：
 * 契约约定返回 {@code id} 而实际缺失时立即抛异常，不返回 null。</p>
 */
final class Results {

    private Results() {
    }

    static Long requiredLong(JsonNode data, String field) {
        Long value = longOrNull(data, field);
        if (value == null) {
            throw new NexusIamTransportException(0, "响应 data 里缺少字段 " + field + ": " + data);
        }
        return value;
    }

    static Long longOrNull(JsonNode data, String field) {
        if (data == null) {
            return null;
        }
        JsonNode value = data.get(field);
        if (value == null || value.isNull()) {
            return null;
        }
        return value.asLong();
    }

    static List<Long> longs(JsonNode data, String field) {
        if (data == null) {
            return List.of();
        }
        JsonNode array = data.get(field);
        if (array == null || !array.isArray()) {
            return List.of();
        }
        List<Long> values = new ArrayList<>(array.size());
        for (JsonNode item : array) {
            if (!item.isNull()) {
                values.add(item.asLong());
            }
        }
        return values;
    }

    static int intOrZero(JsonNode data, String field) {
        if (data == null) {
            return 0;
        }
        JsonNode value = data.get(field);
        return value == null || value.isNull() ? 0 : value.asInt();
    }
}
