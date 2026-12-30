package com.nexusiam.auth;

import com.nexusiam.auth.dto.RegisterFieldVO;
import com.nexusiam.auth.dto.RegisterRequest;
import com.nexusiam.common.api.BizException;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.identity.service.UserAttributeService;
import com.nexusiam.meta.IamFieldOption;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 邀请码接入自助注册的四处衔接点，任何一处缺失都不会编译报错，只会静默失效。
 *
 * <p>四处衔接点分别是：</p>
 * <ol>
 *   <li>{@code RegisterRequest} 上的新字段未进 {@code FIRST_CLASS_FIELDS}：它会被当作扩展属性，
 *       结果是报「不支持的注册字段」或被静默丢弃；</li>
 *   <li>{@code requireConfiguredFields} 的 switch 没有对应的 case：落到 default 去 extras 里查找，
 *       而一级字段永远不在 extras 里，因此<b>勾选必填也无法拦截</b>，这是最危险的一种；</li>
 *   <li>{@link RegisterFieldProvider} 未给出候选：控制台的字段名输入是封闭下拉框，
 *       管理员找不到该名字，功能无法启用；</li>
 *   <li>i18n 种子缺 key：门户上把字段名原样显示成 {@code invitationCode}。</li>
 * </ol>
 */
class RegisterInvitationSeamTest {

    private static final Long TENANT = 7L;
    private static final String FIELD = "invitationCode";
    private static final String SEED_FILE = "src/main/resources/db/schema/09_seed_reference.sql";

    /**
     * 验证码图形挑战的两个字段由 captcha 环节单独消费，不参与「注册字段」配置，
     * 因此刻意不在 {@code FIRST_CLASS_FIELDS} 里。
     */
    private static final Set<String> NOT_CONFIGURABLE = Set.of("captchaToken", "captchaCode");

    /** 控制台注册字段编辑器把它们钉成不可删的恒定行，不该再出现在「新增字段」下拉框里。 */
    private static final Set<String> PINNED_ROWS = Set.of(
            "username", "password", "email", "mobile", "mobileCountryCode", "displayName");

    // ============================== 缝一：一级字段清单 ==============================

    @Test
    @DisplayName("RegisterRequest 的每个字段都必须在一级字段清单里，或明确写着「不参与字段配置」")
    void everyRegisterRequestFieldIsAccountedFor() throws Exception {
        Set<String> firstClass = firstClassFields();
        List<String> unaccounted = new ArrayList<>();
        for (Field field : RegisterRequest.class.getDeclaredFields()) {
            if (field.isSynthetic() || Modifier.isStatic(field.getModifiers())) {
                continue;
            }
            String name = field.getName();
            if (!firstClass.contains(name) && !NOT_CONFIGURABLE.contains(name)) {
                unaccounted.add(name);
            }
        }
        assertTrue(unaccounted.isEmpty(),
                "这些字段既不在 FIRST_CLASS_FIELDS 里、也没写明为什么不参与配置，"
                        + "它们会被当成扩展属性处理: " + unaccounted);
    }

    @Test
    @DisplayName("邀请码是一级字段，但不是任何用户列——它是准入凭据，不该有落库的地方")
    void invitationCodeIsFirstClassButNotAColumn() throws Exception {
        assertTrue(firstClassFields().contains(FIELD));
        assertFalse(RegisterBaseFields.names().contains(FIELD),
                "邀请码不是资料列，混进可写清单就意味着它会被写进 nxi_user");
        assertThrows(BizException.class,
                () -> RegisterBaseFields.apply(new UserCreateRequest(), FIELD, "Ab3xY9kQ2mNp"));
    }

    // ============================== 缝二：必填真的拦得住 ==============================

    @Test
    @DisplayName("勾了必填就必须持码：没填、空串、纯空白都要在建号之前被挡下")
    void requiredInvitationCodeIsEnforcedServerSide() throws Exception {
        Object ctx = contextWithFields(List.of(requiredField(true)));
        for (String blank : Arrays.asList(null, "", "   ")) {
            RegisterRequest request = new RegisterRequest();
            request.setInvitationCode(blank);
            BizException e = assertThrows(BizException.class, () -> requireConfiguredFields(ctx, request),
                    "必填的邀请码没拦住，取值: [" + blank + "]");
            assertTrue(e.getMessage().contains("邀请码"),
                    "报错应当用中文名指代字段，而不是把内部字段名暴露给注册者: " + e.getMessage());
        }
    }

    @Test
    @DisplayName("填了码就放行：这一关只管「有没有」，「有没有效」由 InvitationService 判")
    void filledInvitationCodePassesTheRequiredGate() throws Exception {
        Object ctx = contextWithFields(List.of(requiredField(true)));
        RegisterRequest request = new RegisterRequest();
        request.setInvitationCode("Ab3xY9kQ2mNp");
        requireConfiguredFields(ctx, request);
    }

    @Test
    @DisplayName("没勾必填时不填码也能注册：邀请码是可选准入方式，不是所有租户的硬门槛")
    void optionalInvitationCodeIsNotEnforced() throws Exception {
        Object ctx = contextWithFields(List.of(requiredField(false)));
        requireConfiguredFields(ctx, new RegisterRequest());
    }

    // ============================== 缝三：管理员选得到 ==============================

    @Test
    @DisplayName("字段名下拉框必须给出邀请码，且只给一行、说清它不写入任何用户列")
    void providerOffersInvitationCodeExactlyOnce() {
        List<IamFieldOption> options = providerOptions();
        List<IamFieldOption> matches = options.stream().filter(o -> FIELD.equals(o.name())).toList();
        assertEquals(1, matches.size(), "下拉框里没有邀请码，或者给了两行同名候选");
        IamFieldOption option = matches.get(0);
        assertEquals("注册邀请码", option.label());
        assertFalse(option.custom(), "邀请码不是租户自定义属性");
        assertNotNull(option.hint());
        assertTrue(option.hint().contains("不写入任何用户列"),
                "hint 必须说明值去哪了，否则管理员会以为它落在某一列上: " + option.hint());
        assertTrue(option.hint().contains("必填"), "hint 应当说清勾必填的效果: " + option.hint());
    }

    @Test
    @DisplayName("恒定行不进下拉框：邀请码是唯一的例外，别把这条豁免扩大到用户名密码上")
    void pinnedRowsStayOutOfTheDropdown() {
        Set<String> offered = providerOptions().stream().map(IamFieldOption::name).collect(java.util.stream.Collectors.toSet());
        for (String pinned : PINNED_ROWS) {
            assertFalse(offered.contains(pinned),
                    pinned + " 已经是不可删的恒定行，再给候选只会让管理员配出一个影子副本");
        }
        assertTrue(offered.contains(FIELD), "邀请码不是恒定行，它的「在不在」就是租户的开关");
    }

    // ============================== 缝四：门户上的中文名 ==============================

    @Test
    @DisplayName("中英文种子都要有 register.invitationCode，否则门户把字段名原样显示出来")
    void bothLocalesSeedTheInvitationLabel() throws Exception {
        List<String> lines = Files.readAllLines(Path.of(SEED_FILE), StandardCharsets.UTF_8).stream()
                .filter(line -> line.contains("'register." + FIELD + "'"))
                .toList();
        assertTrue(lines.stream().anyMatch(line -> line.contains("'zh-CN'")),
                "缺 zh-CN 种子，中文门户会显示成 invitationCode");
        assertTrue(lines.stream().anyMatch(line -> line.contains("'en-US'")),
                "缺 en-US 种子，英文门户会显示成 invitationCode");
    }

    // ============================== 反射与桩 ==============================

    @SuppressWarnings("unchecked")
    private static Set<String> firstClassFields() throws Exception {
        Field field = RegisterService.class.getDeclaredField("FIRST_CLASS_FIELDS");
        field.setAccessible(true);
        return (Set<String>) field.get(null);
    }

    private static RegisterFieldVO requiredField(boolean required) {
        return RegisterFieldVO.builder()
                .name(FIELD).label("邀请码").type("text").required(required)
                .build();
    }

    private static List<IamFieldOption> providerOptions() {
        UserAttributeService attributeService = mock(UserAttributeService.class);
        when(attributeService.activeSchemas(anyLong())).thenReturn(List.of());
        return new RegisterFieldProvider(attributeService).options(TENANT);
    }

    /**
     * 造一个只关心 fields 的 RegisterContext。
     *
     * <p>按 record 组件逐个从 {@code unavailable()} 模板上取值再替换 fields，而不是照位置抄一串实参：
     * 这个私有 record 以后加组件时，本测试不该因为参数错位而失败。</p>
     */
    private static Object contextWithFields(List<RegisterFieldVO> fields) throws Exception {
        Class<?> type = Class.forName("com.nexusiam.auth.RegisterService$RegisterContext");
        Method unavailable = type.getDeclaredMethod("unavailable", Long.class, String.class);
        unavailable.setAccessible(true);
        Object template = unavailable.invoke(null, TENANT, null);
        RecordComponent[] components = type.getRecordComponents();
        Class<?>[] types = new Class<?>[components.length];
        Object[] args = new Object[components.length];
        for (int i = 0; i < components.length; i++) {
            types[i] = components[i].getType();
            Method accessor = components[i].getAccessor();
            accessor.setAccessible(true);
            args[i] = "fields".equals(components[i].getName()) ? fields : accessor.invoke(template);
        }
        Constructor<?> constructor = type.getDeclaredConstructor(types);
        constructor.setAccessible(true);
        return constructor.newInstance(args);
    }

    /** 依赖全用 mock 顶上：被测方法只读 ctx / request / extras，一个依赖都不碰。 */
    private static void requireConfiguredFields(Object ctx, RegisterRequest request) throws Exception {
        Constructor<?> constructor = RegisterService.class.getDeclaredConstructors()[0];
        constructor.setAccessible(true);
        Object[] dependencies = Arrays.stream(constructor.getParameterTypes())
                .map(type -> mock(type))
                .toArray();
        Object service = constructor.newInstance(dependencies);
        Method method = RegisterService.class.getDeclaredMethod("requireConfiguredFields",
                ctx.getClass(), RegisterRequest.class, Map.class);
        method.setAccessible(true);
        try {
            method.invoke(service, ctx, request, Map.of());
        } catch (InvocationTargetException e) {
            if (e.getCause() instanceof RuntimeException cause) {
                throw cause;
            }
            throw e;
        }
    }
}