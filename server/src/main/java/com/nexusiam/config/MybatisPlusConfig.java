package com.nexusiam.config;

import com.baomidou.mybatisplus.annotation.DbType;
import com.baomidou.mybatisplus.core.handlers.MetaObjectHandler;
import com.baomidou.mybatisplus.extension.plugins.MybatisPlusInterceptor;
import com.baomidou.mybatisplus.extension.plugins.inner.BlockAttackInnerInterceptor;
import com.baomidou.mybatisplus.extension.plugins.inner.PaginationInnerInterceptor;
import com.nexusiam.common.tenant.TenantContext;
import org.apache.ibatis.reflection.MetaObject;
import org.mybatis.spring.annotation.MapperScan;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;

@Configuration
@MapperScan(basePackages = "com.nexusiam", annotationClass = org.apache.ibatis.annotations.Mapper.class)
public class MybatisPlusConfig {

    @Bean
    public MybatisPlusInterceptor mybatisPlusInterceptor() {
        MybatisPlusInterceptor interceptor = new MybatisPlusInterceptor();
        PaginationInnerInterceptor pagination = new PaginationInnerInterceptor(DbType.MYSQL);
        pagination.setMaxLimit(1000L);
        pagination.setOverflow(false);
        interceptor.addInnerInterceptor(pagination);
        interceptor.addInnerInterceptor(new BlockAttackInnerInterceptor());
        return interceptor;
    }

    /**
     * 自动填充审计字段。租户隔离在 Service 层显式处理，
     * 因为大量表需要跨租户读取平台级（tenant_id = 0）数据。
     *
     * <p>唯一例外是 {@code tenantId} 本身：填错后只能人工改库纠正，
     * 业务代码无法保证每处 insert 都显式赋值，因此统一在此按生效租户兜底。
     */
    @Component
    public static class AutoFillHandler implements MetaObjectHandler {

        @Override
        public void insertFill(MetaObject metaObject) {
            LocalDateTime now = LocalDateTime.now();
            strictInsertFill(metaObject, "createdAt", LocalDateTime.class, now);
            strictInsertFill(metaObject, "updatedAt", LocalDateTime.class, now);
            strictInsertFill(metaObject, "deleted", Integer.class, 0);
            String operator = currentOperator();
            if (operator != null) {
                strictInsertFill(metaObject, "createdBy", String.class, operator);
                strictInsertFill(metaObject, "updatedBy", String.class, operator);
            }
            if (hasField(metaObject, "tenantId") && getField(metaObject, "tenantId") == null) {
                // 必须是生效租户：平台管理员切换到租户 B 后新建的行若仍落在物理租户 A 上，
                // 随后的列表查询（按 B 过滤）表现为保存成功但列表无该记录，
                // 且错误数据已静默落在另一个租户名下
                long tenantId = TenantContext.effectiveTenantId();
                if (tenantId != TenantContext.PLATFORM_TENANT_ID) {
                    strictInsertFill(metaObject, "tenantId", Long.class, tenantId);
                }
            }
        }

        @Override
        public void updateFill(MetaObject metaObject) {
            strictUpdateFill(metaObject, "updatedAt", LocalDateTime.class, LocalDateTime.now());
            String operator = currentOperator();
            if (operator != null) {
                strictUpdateFill(metaObject, "updatedBy", String.class, operator);
            }
        }

        private boolean hasField(MetaObject metaObject, String field) {
            return metaObject.hasSetter(field);
        }

        private Object getField(MetaObject metaObject, String field) {
            return metaObject.hasGetter(field) ? metaObject.getValue(field) : null;
        }

        private String currentOperator() {
            String username = TenantContext.username();
            if (username != null && !username.isBlank()) {
                return username;
            }
            Long userId = TenantContext.userId();
            return userId == null ? null : "user:" + userId;
        }
    }
}
