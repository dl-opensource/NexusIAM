package com.nexusiam.auth;

import com.nexusiam.common.api.BizException;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.meta.BaseUserFields;
import com.nexusiam.meta.IamFieldOption;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 验证 {@link RegisterBaseFields} 不漂移，并验证它确实把值写入了目标列。
 *
 * <p>本类防护的不是编译错误，而是两种静默失效：</p>
 * <ul>
 *   <li>为 {@link UserCreateRequest} 新增字段却未在此声明，于是它对注册页既不可写也不在排除清单里，
 *       无法判断是刻意还是遗漏；</li>
 *   <li>{@code options()} 给出的名字与实际写入器不一致：下拉框里可选、却无法保存，
 *       管理员在界面上看不出任何异常。</li>
 * </ul>
 */
class RegisterBaseFieldsTest {

    private static List<String> createRequestFields() {
        List<String> names = new ArrayList<>();
        for (Field field : UserCreateRequest.class.getDeclaredFields()) {
            if (field.isSynthetic() || Modifier.isStatic(field.getModifiers())) {
                continue;
            }
            names.add(field.getName());
        }
        return names;
    }

    /** 每个可写字段的取值器，用来验证 apply 真的写进了对应的列。 */
    private static Map<String, Function<UserCreateRequest, Object>> getters() {
        Map<String, Function<UserCreateRequest, Object>> map = new LinkedHashMap<>();
        map.put("realName", UserCreateRequest::getRealName);
        map.put("nickname", UserCreateRequest::getNickname);
        map.put("gender", UserCreateRequest::getGender);
        map.put("birthDate", UserCreateRequest::getBirthDate);
        map.put("locale", UserCreateRequest::getLocale);
        map.put("timezone", UserCreateRequest::getTimezone);
        map.put("employeeNo", UserCreateRequest::getEmployeeNo);
        map.put("jobTitle", UserCreateRequest::getJobTitle);
        return map;
    }

    @Test
    @DisplayName("建号请求的每个字段都必须在「可写」或「刻意排除」里表过态")
    void everyCreateRequestFieldIsAccountedFor() {
        Set<String> writable = RegisterBaseFields.names();
        Set<String> excluded = RegisterBaseFields.exclusions().keySet();
        List<String> unaccounted = new ArrayList<>();
        for (String name : createRequestFields()) {
            if (!writable.contains(name) && !excluded.contains(name)) {
                unaccounted.add(name);
            }
        }
        assertTrue(unaccounted.isEmpty(),
                "这些字段既没开放给注册页、也没写排除理由，请在 RegisterBaseFields 里表态: " + unaccounted);
    }

    @Test
    @DisplayName("可写与排除两份清单不能重叠，且排除理由必须说得清")
    void writableAndExcludedAreDisjointAndExplained() {
        RegisterBaseFields.exclusions().forEach((name, reason) -> {
            assertFalse(RegisterBaseFields.names().contains(name),
                    name + " 同时出现在可写与排除清单里");
            assertTrue(reason != null && reason.trim().length() >= 10,
                    name + " 的排除理由太短，看不出为什么不能开放给注册者: " + reason);
        });
    }

    @Test
    @DisplayName("开放给注册页的字段必须在 BaseUserFields 里有中文名与分组")
    void everyWritableFieldIsDescribedByTheCatalog() {
        for (String name : RegisterBaseFields.names()) {
            IamFieldOption option = BaseUserFields.find(name);
            assertNotNull(option, name + " 不在 BaseUserFields 里，下拉框给不出中文名");
            assertFalse(option.custom(), name + " 是资料列，不该被标成自定义属性");
        }
    }

    @Test
    @DisplayName("下拉框候选与写入器必须一一对应，且 hint 指明落到哪一列")
    void optionsMatchTheWriters() {
        List<IamFieldOption> options = RegisterBaseFields.options();
        assertEquals(RegisterBaseFields.names().size(), options.size(),
                "候选数量与可写字段数量不一致");
        Set<String> getters = getters().keySet();
        for (IamFieldOption option : options) {
            assertTrue(RegisterBaseFields.names().contains(option.name()),
                    "候选 " + option.name() + " 没有对应的写入器，选了也存不进去");
            assertTrue(getters.contains(option.name()),
                    "候选 " + option.name() + " 在本测试里没有取值器，无法验证它写到哪一列");
            assertTrue(option.hint() != null && option.hint().startsWith("写入用户资料列 nxi_user."),
                    option.name() + " 的 hint 必须说明落到哪一列，管理员才知道值去哪了: " + option.hint());
        }
    }

    @Test
    @DisplayName("apply 把每个可写字段写进对应的列")
    void applyWritesEveryField() {
        UserCreateRequest request = new UserCreateRequest();
        RegisterBaseFields.apply(request, "realName", "张三");
        RegisterBaseFields.apply(request, "nickname", "小张");
        RegisterBaseFields.apply(request, "gender", "male");
        RegisterBaseFields.apply(request, "birthDate", "2000-01-31");
        RegisterBaseFields.apply(request, "locale", "zh-CN");
        RegisterBaseFields.apply(request, "timezone", "Asia/Shanghai");
        RegisterBaseFields.apply(request, "employeeNo", "E0001");
        RegisterBaseFields.apply(request, "jobTitle", "工程师");

        assertEquals("张三", request.getRealName());
        assertEquals("小张", request.getNickname());
        assertEquals("male", request.getGender());
        assertEquals(LocalDate.of(2000, 1, 31), request.getBirthDate());
        assertEquals("zh-CN", request.getLocale());
        assertEquals("Asia/Shanghai", request.getTimezone());
        assertEquals("E0001", request.getEmployeeNo());
        assertEquals("工程师", request.getJobTitle());
    }

    @Test
    @DisplayName("日期字段吃门户的 ISO 格式，也吃人会手打的斜杠与点号写法")
    void applyParsesTheDateShapesThePortalAndHumansProduce() {
        UserCreateRequest request = new UserCreateRequest();
        RegisterBaseFields.apply(request, "birthDate", "2000-01-31");
        assertEquals(LocalDate.of(2000, 1, 31), request.getBirthDate());
        RegisterBaseFields.apply(request, "birthDate", "2000/1/31");
        assertEquals(LocalDate.of(2000, 1, 31), request.getBirthDate());
        RegisterBaseFields.apply(request, "birthDate", "2000.1.31");
        assertEquals(LocalDate.of(2000, 1, 31), request.getBirthDate());
    }

    @Test
    @DisplayName("认不出的日期报中文错误，而不是塞个字符串进 DATE 列")
    void applyRejectsUnparseableDates() {
        UserCreateRequest request = new UserCreateRequest();
        for (String bad : List.of("31/01/2000", "2000-13-45", "二零零零年一月三十一日", "2000-01-31T08:00:00Z")) {
            BizException e = assertThrows(BizException.class,
                    () -> RegisterBaseFields.apply(request, "birthDate", bad),
                    "应当拒绝: " + bad);
            assertTrue(e.getMessage().contains("出生日期"), "错误信息应当用中文名指代字段: " + e.getMessage());
            assertTrue(e.getMessage().contains("yyyy-MM-dd"), "错误信息应当给出正确格式: " + e.getMessage());
        }
    }

    @Test
    @DisplayName("超过列宽的值在建号之前就被挡下，而不是让 MySQL 报 Data too long")
    void applyRejectsOverlongValues() {
        UserCreateRequest request = new UserCreateRequest();
        // real_name 是 VARCHAR(64)
        BizException e = assertThrows(BizException.class,
                () -> RegisterBaseFields.apply(request, "realName", "名".repeat(65)));
        assertTrue(e.getMessage().contains("真实姓名"), e.getMessage());
        assertTrue(e.getMessage().contains("64"), e.getMessage());

        // gender 是 VARCHAR(16)，注册页把它配成 select 时管理员可能给出很长的候选值
        assertThrows(BizException.class,
                () -> RegisterBaseFields.apply(request, "gender", "性".repeat(17)));
        // locale 是 VARCHAR(16)
        assertThrows(BizException.class,
                () -> RegisterBaseFields.apply(request, "locale", "zh-Hans-CN-x-icu".repeat(2)));
    }

    @Test
    @DisplayName("长度上限必须与 DDL 的列宽一致")
    void maxLengthsMatchTheColumns() {
        Map<String, Integer> columnWidth = Map.of(
                "realName", 64, "nickname", 64, "gender", 16, "birthDate", 10,
                "locale", 16, "timezone", 64, "employeeNo", 64, "jobTitle", 128);
        assertEquals(RegisterBaseFields.names(), columnWidth.keySet(),
                "可写字段清单与列宽表不一致，有一边改了另一边没改");
        UserCreateRequest request = new UserCreateRequest();
        columnWidth.forEach((name, width) -> {
            String value = name.equals("birthDate") ? "2000-01-31" : "a".repeat(width);
            RegisterBaseFields.apply(request, name, value);
            assertThrows(BizException.class,
                    () -> RegisterBaseFields.apply(request, name,
                            name.equals("birthDate") ? "2000-01-311" : "a".repeat(width + 1)),
                    name + " 超过 " + width + " 就该被挡下");
        });
    }

    @Test
    @DisplayName("能提权或伪造 HR 数据的列一律不开放给注册者")
    void privilegeAndHrColumnsStayExcluded() {
        Set<String> excluded = RegisterBaseFields.exclusions().keySet();
        for (String name : List.of("status", "userType", "primaryOrgId", "orgIds", "externalId",
                "avatar", "remark", "hireDate", "leaveDate", "mustChangePassword", "rawPassword")) {
            assertTrue(excluded.contains(name), name + " 必须在排除清单里");
            assertFalse(RegisterBaseFields.handles(name), name + " 不能被开放给自助注册");
        }
    }

    @Test
    @DisplayName("不在清单里的名字被拒绝，而不是当成普通文本放行")
    void applyRejectsUnknownNames() {
        UserCreateRequest request = new UserCreateRequest();
        BizException e = assertThrows(BizException.class,
                () -> RegisterBaseFields.apply(request, "department", "研发部"));
        assertTrue(e.getMessage().contains("department"), e.getMessage());
    }
}
