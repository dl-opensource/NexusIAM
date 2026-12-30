package com.nexusiam.meta;

import com.nexusiam.identity.entity.UserEntity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 盯着 {@link BaseUserFields} 与 {@link UserEntity} 不漂移。
 *
 * <p>{@code BaseUserFields} 是手写的，因为它必须只列「能拿给外部系统看」的列。
 * 手写清单的风险是加了列忘了表态：新列既不在可暴露清单里、也不在排除清单里，
 * 于是它对所有下拉框都不可见，而没人知道这是刻意还是漏了。
 * 这里强制每个 {@code nxi_user} 列都必须二选一并写明理由。</p>
 */
class BaseUserFieldsDriftTest {

    /** JWT 声明名允许的字符：RFC 7519 只要求是 JSON 对象键，这里按项目实际用到的收窄 */
    private static final Pattern CLAIM_NAME = Pattern.compile("^[a-z][a-z0-9_]{0,63}$");

    private static List<String> userEntityFields() {
        List<String> names = new ArrayList<>();
        for (Field field : UserEntity.class.getDeclaredFields()) {
            // Lombok 不生成静态字段，但 serialVersionUID 与覆盖率插桩字段会被一并计入
            if (field.isSynthetic() || Modifier.isStatic(field.getModifiers())) {
                continue;
            }
            names.add(field.getName());
        }
        return names;
    }

    @Test
    @DisplayName("nxi_user 的每一列都必须在「可暴露」或「刻意排除」里表过态")
    void everyUserColumnIsAccountedFor() {
        Set<String> exposed = BaseUserFields.names();
        Set<String> excluded = BaseUserFields.exclusions().keySet();
        List<String> unaccounted = new ArrayList<>();
        for (String name : userEntityFields()) {
            if (!exposed.contains(name) && !excluded.contains(name)) {
                unaccounted.add(name);
            }
        }
        assertTrue(unaccounted.isEmpty(),
                "这些 nxi_user 列在 BaseUserFields 里既没开放也没写明排除理由: " + unaccounted
                        + "。能对外暴露就加进 BASE，不能就加进 EXCLUDED 并写清原因。");
    }

    @Test
    @DisplayName("可暴露与排除两份清单不能重叠，排除理由不能是空话")
    void exclusionsAreDisjointAndExplained() {
        BaseUserFields.exclusions().forEach((name, reason) -> {
            assertFalse(BaseUserFields.names().contains(name),
                    name + " 同时出现在可暴露与排除清单里");
            assertTrue(reason != null && reason.length() >= 6,
                    name + " 的排除理由太短，看不出为什么不能开放: " + reason);
        });
    }

    @Test
    @DisplayName("基础字段清单自身合法：不重名、必填项齐全、类型在约定词表内")
    void baseOptionsAreWellFormed() {
        Set<String> seen = new LinkedHashSet<>();
        Set<String> types = Set.of("text", "email", "mobile", "date", "number",
                "boolean", "select", "textarea", "list");
        for (IamFieldOption option : BaseUserFields.all()) {
            assertTrue(seen.add(option.name()), "字段名重复: " + option.name());
            assertTrue(option.label() != null && !option.label().isBlank(),
                    option.name() + " 缺中文显示名，下拉框里会显示成空白");
            assertTrue(option.group() != null && !option.group().isBlank(),
                    option.name() + " 缺分组，下拉框里没法归节");
            assertTrue(types.contains(option.type()),
                    option.name() + " 的控件类型不在约定词表里: " + option.type());
            assertFalse(option.custom(), "基础字段不该被标成自定义属性: " + option.name());
            assertEquals(option, BaseUserFields.find(option.name()),
                    option.name() + " 通过 find 取不回同一条描述");
        }
    }

    @Test
    @DisplayName("每个基础字段都必须有 OIDC 声明名，且命名符合声明名约定")
    void everyBaseFieldMapsToAClaim() {
        for (IamFieldOption option : BaseUserFields.all()) {
            String claim = BaseUserFields.claimOf(option.name());
            assertTrue(claim != null && CLAIM_NAME.matcher(claim).matches(),
                    option.name() + " 没有合法的 OIDC 声明名: " + claim
                            + "。按应用配置 token 字段的下拉框要用它当选项值。");
        }
    }

    @Test
    @DisplayName("安全与口令生命周期字段必须留在排除清单里")
    void securityFieldsStayExcluded() {
        // 这几列开放为可选字段后，接入方以及任何能读取令牌的一方即可获得
        // 账号安全状态的完整信息。本测试固定该排除清单，改动必须显式进行。
        for (String name : List.of("failedLoginCount", "lockedUntil", "lastLoginIp",
                "mfaEnabled", "mfaEnrolledFactors", "isPlatformAdmin",
                "passwordChangedAt", "passwordExpiredAt", "mustChangePassword")) {
            assertTrue(BaseUserFields.exclusions().containsKey(name),
                    name + " 从排除清单里消失了，它不该出现在任何字段下拉框中");
            assertFalse(BaseUserFields.contains(name), name + " 被开放成可暴露字段了");
        }
    }
}
