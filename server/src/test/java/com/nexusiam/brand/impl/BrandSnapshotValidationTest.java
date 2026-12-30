package com.nexusiam.brand.impl;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 品牌快照写入前的取值校验：登录背景类型 + 五个主题色。
 *
 * <p>这条测试是补上来的。白名单校验当初就写进了 {@code validateColors}，但判据误写成
 * {@code !BACKGROUND_TYPES.contains(normalizeBackgroundType(type))} —— {@code normalizeBackgroundType}
 * 认不出时返回 {@code COLOR}，而 {@code COLOR} 永远在白名单里，于是那个 {@code throw} 成了不可达代码。
 * 后果不是报错而是静默：{@code loginBackgroundType=VIDEO} 能一路进库，发布后被归一成 COLOR，
 * 渲染层把一串背景取值当颜色用，租户看到的是「配了却没生效」；而手册与控制台注释都照着「会被拒」写的。
 * 以「白名单之外必须抛出」固定该分支的行为。</p>
 *
 * <p>直接调静态方法而不走 {@code saveDraft}：后者要把 jdbcTemplate 和两张 Mapper 全套 mock，
 * 而这段校验不碰任何实例状态。</p>
 */
class BrandSnapshotValidationTest {

    @Test
    @DisplayName("白名单之外的背景类型在写入前就被拒，不把错值留到发布之后")
    void rejectsUnknownBackgroundType() {
        BizException ex = assertThrows(BizException.class,
                () -> BrandService.validateColors(snapshot("loginBackgroundType", "VIDEO")));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("VIDEO"), "文案要带上闯祸的原值，否则管理员不知道该改哪里");
        assertTrue(ex.getMessage().contains("IMAGE"), "文案要列出可用取值");
    }

    @Test
    @DisplayName("三个合法取值放行，大小写与首尾空白仍宽容")
    void acceptsKnownTypesRegardlessOfCaseAndSpaces() {
        for (String type : List.of("COLOR", "GRADIENT", "IMAGE", "image", " Gradient ")) {
            assertDoesNotThrow(() -> BrandService.validateColors(snapshot("loginBackgroundType", type)),
                    "合法取值不该被拒：" + type);
        }
    }

    @Test
    @DisplayName("没填或填空白串不算错误：那是「没配背景」，由渲染层按纯色兜底")
    void missingOrBlankTypeIsNotAnError() {
        assertDoesNotThrow(() -> BrandService.validateColors(snapshot("loginBackgroundType", null)));
        assertDoesNotThrow(() -> BrandService.validateColors(snapshot("loginBackgroundType", "   ")));
        assertDoesNotThrow(() -> BrandService.validateColors(new LinkedHashMap<>()));
    }

    @Test
    @DisplayName("归一方法本身的行为不变：认不出的一律按 COLOR 渲染")
    void normalizeStillFallsBackToColor() {
        assertEquals("IMAGE", BrandService.normalizeBackgroundType(" image "));
        assertEquals("COLOR", BrandService.normalizeBackgroundType("VIDEO"));
        assertEquals("COLOR", BrandService.normalizeBackgroundType(null));
    }

    @Test
    @DisplayName("主题色同样在写入前被拒：非法颜色会让 CSS 变量整条失效")
    void rejectsIllegalPrimaryColor() {
        Map<String, Object> snapshot = snapshot("primaryColor", "#zzzz");

        BizException ex = assertThrows(BizException.class, () -> BrandService.validateColors(snapshot));

        assertEquals(ErrorCode.BAD_REQUEST.getCode(), ex.getCode());
        assertTrue(ex.getMessage().contains("primaryColor"));
    }

    @Test
    @DisplayName("合法颜色与空值都不报错")
    void acceptsLegalColors() {
        assertDoesNotThrow(() -> BrandService.validateColors(snapshot("primaryColor", "#1677ff")));
        assertDoesNotThrow(() -> BrandService.validateColors(snapshot("errorColor", null)));
    }

    private static Map<String, Object> snapshot(String key, Object value) {
        Map<String, Object> snapshot = new LinkedHashMap<>();
        snapshot.put(key, value);
        return snapshot;
    }
}
