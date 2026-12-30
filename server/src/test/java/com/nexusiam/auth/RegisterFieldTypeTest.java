package com.nexusiam.auth;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 注册字段类型词表的纯单元测试：不加载 Spring 上下文、不连数据库。
 *
 * <p>词表有三处必须一致：后端 {@link RegisterService#normalizeType}、门户
 * {@code RegisterPage.controlOf}、控制台「注册字段」的类型下拉。取值集合分家会导致
 * 管理员在控制台选了「多行文本」而门户渲染单行输入框，且界面上看不出异常。
 * 这里固定后端这一侧：任何写法都必须归一到 {@link RegisterService#FIELD_TYPES} 里的值。</p>
 */
class RegisterFieldTypeTest {

    @ParameterizedTest
    @ValueSource(strings = {"text", "email", "mobile", "password", "select", "date", "textarea"})
    @DisplayName("七种规范类型都是不动点：门户与下拉框用的就是这些字面量，不能被改写成别的")
    void canonicalTypesAreFixedPoints(String type) {
        assertEquals(type, RegisterService.normalizeType(type));
        // 历史配置里存的是大写枚举，升级之后不能因为大小写就换一种控件
        assertEquals(type, RegisterService.normalizeType(type.toUpperCase()));
        assertTrue(RegisterService.FIELD_TYPES.contains(type));
    }

    @ParameterizedTest
    @CsvSource({
            "MAIL, email",
            "TEL, mobile",
            "PHONE, mobile",
            "SMS, mobile",
            "DROPDOWN, select",
            "CHOICE, select",
            "RADIO, select",
            "COMBOBOX, select",
            "DATETIME, date",
            "BIRTHDAY, date",
            "BIRTH_DATE, date",
            "MULTILINE, textarea",
    })
    @DisplayName("别名一律归一到规范值：控制台早期是自由文本，库里存着这些写法")
    void aliasesAreCanonicalized(String raw, String expected) {
        assertEquals(expected, RegisterService.normalizeType(raw));
    }

    @Test
    @DisplayName("大小写与首尾空白不影响归一化结果")
    void toleratesCaseAndWhitespace() {
        assertEquals("email", RegisterService.normalizeType("  Email "));
        assertEquals("select", RegisterService.normalizeType("dropDown"));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"   ", "COLOR", "richtext", "number"})
    @DisplayName("认不出来的类型退回单行文本，而不是抛异常或下发一个门户画不出来的值")
    void unknownTypesFallBackToText(String raw) {
        assertEquals("text", RegisterService.normalizeType(raw));
    }

    /**
     * UserAttrSchemaSaveRequest 用 {@code @Pattern(regexp = "STRING|NUMBER|BOOLEAN|DATE|ENUM|JSON")}
     * 把扩展属性的类型闭合成六种，所以这里的输入域是可穷举的 ——
     * 穷举一遍就能证明「必填扩展属性自动进注册表单」这条路径不会下发门户画不出来的类型。
     */
    @ParameterizedTest
    @ValueSource(strings = {"STRING", "NUMBER", "BOOLEAN", "DATE", "ENUM", "JSON"})
    @DisplayName("扩展属性的六种合法类型都落在规范词表里")
    void attributeTypesStayInsideVocabulary(String fieldType) {
        String type = RegisterService.attributeType(fieldType);
        assertTrue(RegisterService.FIELD_TYPES.contains(type),
                "扩展属性类型 " + fieldType + " 归一化成了词表外的值: " + type);
    }

    @Test
    @DisplayName("扩展属性里只有 ENUM 与 BOOLEAN 变成下拉，DATE 变成日期，其余按单行文本收")
    void attributeTypeMapping() {
        assertEquals("select", RegisterService.attributeType("ENUM"));
        assertEquals("select", RegisterService.attributeType("BOOLEAN"));
        assertEquals("date", RegisterService.attributeType("DATE"));
        assertEquals("text", RegisterService.attributeType("STRING"));
        assertEquals("text", RegisterService.attributeType("NUMBER"));
        assertEquals("text", RegisterService.attributeType("JSON"));
        assertEquals("text", RegisterService.attributeType(null));
    }

    @Test
    @DisplayName("词表顺序就是控制台下拉的顺序，首个是 text：新增字段时的默认类型")
    void vocabularyOrderIsStable() {
        assertEquals(List.of("text", "email", "mobile", "password", "select", "date", "textarea"),
                RegisterService.FIELD_TYPES);
    }
}
