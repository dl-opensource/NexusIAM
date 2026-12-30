package com.nexusiam.sdk;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.fasterxml.jackson.module.paramnames.ParameterNamesModule;

/**
 * SDK 内部使用的 Jackson 配置。
 *
 * <p>公开该配置用于测试验证反序列化行为与运行时一致，避免测试另行配置宽松的 mapper。</p>
 */
public final class Mappers {

    private Mappers() {
    }

    /**
     * 基于给定 mapper 创建副本后调整，不修改传入实例。
     *
     * <p>两处调整为必需：跳过 null，否则未赋值字段会以 {@code "field":null} 发送，更新类接口会将其视为显式提交空值；
     * 忽略未知字段，服务端新增字段时 SDK 不抛反序列化异常。</p>
     */
    public static ObjectMapper create(ObjectMapper source) {
        ObjectMapper mapper = source == null ? new ObjectMapper() : source.copy();
        mapper.registerModule(new JavaTimeModule());
        mapper.registerModule(new ParameterNamesModule());
        mapper.disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        mapper.disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        mapper.setSerializationInclusion(JsonInclude.Include.NON_NULL);
        return mapper;
    }
}
