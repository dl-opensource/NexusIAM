package com.nexusiam.common.web;

import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * ValidationMessages.properties 必须被 Bean Validation 实际读取。
 *
 * <p>全站两百余处 {@code @Size} / {@code @NotBlank} 未写自定义 message，界面提示直接来自默认模板。
 * 默认模板为英文（"size must be between 0 and 512"），而 {@code GlobalExceptionHandler} 将
 * 「字段名: 消息」原样交给控制台的错误提示，中文界面因此出现英文术语，
 * 管理员无法直接判断是哪个字段超出多少长度。本测试固定该链路的前半段：注解不写 message 时取到中文模板，
 * 且 {@code {min}} / {@code {max}} 被正确填充。</p>
 *
 * <p>断言使用整句相等而非 contains：{@code .properties} 若按非 UTF-8 读入，
 * 中文先出现乱序字符而句子结构不变，contains 无法检出，整句比对可以检出。</p>
 */
class ValidationMessagesTest {

    private static final Validator VALIDATOR = Validation.buildDefaultValidatorFactory().getValidator();

    @Test
    @DisplayName("@Size 超限回中文，并带上上下限")
    void sizeMessageIsLocalized() {
        Set<ConstraintViolation<Payload>> violations = VALIDATOR.validate(new Payload("x".repeat(65), "ok"));

        assertEquals(1, violations.size());
        assertEquals("长度必须在 0 到 64 个字符之间", violations.iterator().next().getMessage());
    }

    @Test
    @DisplayName("@NotBlank 留空回「不能为空」")
    void blankMessageIsLocalized() {
        Set<ConstraintViolation<Payload>> violations = VALIDATOR.validate(new Payload("ok", "   "));

        assertEquals(1, violations.size());
        assertEquals("不能为空", violations.iterator().next().getMessage());
    }

    @Test
    @DisplayName("注解自带 message 的仍然优先，默认模板不覆盖它")
    void explicitMessageWins() {
        Set<ConstraintViolation<Payload>> violations = VALIDATOR.validate(new Payload("ok", "一二三四五"));

        assertEquals(1, violations.size());
        assertEquals("编码最多四个字符", violations.iterator().next().getMessage());
    }

    /** 只用于取约束注解，字段可见性按 Bean Validation 规范直接读。 */
    static class Payload {

        @Size(max = 64)
        String code;

        @NotBlank
        String name;

        @Size(max = 4, message = "编码最多四个字符")
        String shortCode;

        Payload(String code, String name) {
            this.code = code;
            this.name = name;
            this.shortCode = name;
        }
    }
}
