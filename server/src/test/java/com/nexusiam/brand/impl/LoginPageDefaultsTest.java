package com.nexusiam.brand.impl;

import com.fasterxml.jackson.core.type.TypeReference;
import com.nexusiam.asset.AssetService;
import com.nexusiam.audit.AuditService;
import com.nexusiam.brand.impl.entity.LoginPageConfigEntity;
import com.nexusiam.brand.impl.mapper.LoginPageConfigMapper;
import com.nexusiam.common.event.IdentityEventPublisher;
import com.nexusiam.common.util.JsonUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 登录页出厂默认的纯单元测试：不加载 Spring 上下文、不连数据库，mapper 一律 mock。
 *
 * <p>盯的是「全新安装拿到什么」这件事。自助注册与注册字段这两列过去默认全空，
 * 于是 {@code registerNeedVerify=1} 成了一个假开关 —— 核验通道是从字段里推出来的
 * （{@code RegisterService.verifyChannelsOf} 只认名为 email 或类型为 email 的字段），
 * 没有邮箱字段时既不发码也不校验，而界面上它显示为打开。
 * 此处固定「注册页默认开放且默认包含一个必填邮箱字段」，
 * 同时固定另一项约束：已经存过配置行的租户一律走库里的值，出厂默认不许覆盖管理员的选择。</p>
 */
class LoginPageDefaultsTest {

    private LoginPageConfigMapper pageMapper;
    private LoginPageService service;

    @BeforeEach
    void setUp() {
        pageMapper = mock(LoginPageConfigMapper.class);
        service = new LoginPageService(pageMapper,
                mock(BrandVersionService.class),
                mock(BrandService.class),
                mock(AssetService.class),
                mock(AuditService.class),
                mock(IdentityEventPublisher.class),
                mock(JdbcTemplate.class));
    }

    @Test
    @DisplayName("全新安装的注册页：自助注册默认开放，并带一个必填邮箱字段")
    void registerDefaultsEnableSelfRegistrationWithEmailField() {
        when(pageMapper.selectOne(any())).thenReturn(null);

        LoginPageConfigEntity entity = service.effective(0L, "REGISTER");

        assertEquals(Integer.valueOf(1), entity.getAllowSelfRegister());
        // 出厂就是 1：配合下面的邮箱字段，「注册后需验证」才真的等于邮箱验证码注册
        assertEquals(Integer.valueOf(1), entity.getRegisterNeedVerify());
        /*
         * 出厂必须是 0。它一旦是 1，「配了邮箱验证码的注册」就等于「任何人拿到邮箱就能建一个活跃账号」，
         * 而存量租户被增量 DDL 填出来的却是 0 —— 新装安装不能比存量安装更松。
         */
        assertEquals(Integer.valueOf(0), entity.getRegisterAutoActivate());
        List<Map<String, Object>> fields = fields(entity);
        assertEquals(1, fields.size(), "默认仅播种邮箱一项，用户名与口令由后端固定提供，在此配置属可被删除的重复定义");
        assertEquals("email", fields.get(0).get("name"));
        assertEquals("email", fields.get(0).get("type"));
        assertEquals(Boolean.TRUE, fields.get(0).get("required"));
    }

    @Test
    @DisplayName("默认字段序列化成 JSON 之后键序稳定：Map.of 的迭代顺序随 JVM 实例变化，会让两份相同的快照在版本比对里被判成 MODIFIED")
    void defaultFieldsSerializeWithStableKeyOrder() {
        String json = JsonUtils.toJson(LoginPageService.DEFAULT_REGISTER_FIELDS);

        assertEquals("[{\"name\":\"email\",\"label\":\"邮箱\",\"type\":\"email\",\"required\":true,"
                + "\"placeholder\":\"用于接收注册验证码与找回密码\"}]", json);
    }

    @Test
    @DisplayName("出厂默认字段不可就地修改：它同时被 HTTP 端点原样返回")
    void defaultFieldsAreImmutable() {
        assertThrows(UnsupportedOperationException.class,
                () -> LoginPageService.DEFAULT_REGISTER_FIELDS.get(0).put("name", "hacked"));
        assertThrows(UnsupportedOperationException.class,
                () -> LoginPageService.DEFAULT_REGISTER_FIELDS.add(Map.of("name", "extra")));
    }

    @Test
    @DisplayName("其余页面类型不碰这两列：allowSelfRegister 保持关闭，注册字段留空")
    void nonRegisterPagesKeepRegisterColumnsUntouched() {
        when(pageMapper.selectOne(any())).thenReturn(null);

        LoginPageConfigEntity entity = service.effective(0L, "LOGIN");

        assertEquals(Integer.valueOf(0), entity.getAllowSelfRegister());
        assertNull(entity.getRegisterFields());
    }

    @Test
    @DisplayName("租户自己没配就退回平台级（tenantId=0）那一行，而不是直接给出厂默认")
    void tenantFallsBackToPlatformRowBeforeDefaults() {
        LoginPageConfigEntity platform = new LoginPageConfigEntity();
        platform.setTenantId(0L);
        platform.setPageType("REGISTER");
        platform.setAllowSelfRegister(0);
        platform.setRegisterFields("[{\"name\":\"mobile\",\"type\":\"mobile\",\"required\":true}]");
        when(pageMapper.selectOne(any())).thenReturn(null, platform);

        LoginPageConfigEntity entity = service.effective(7L, "REGISTER");

        assertEquals(Integer.valueOf(0), entity.getAllowSelfRegister(), "平台级显式关掉了自助注册，出厂默认不许把它打开");
        assertEquals(1, fields(entity).size());
        assertEquals("mobile", fields(entity).get(0).get("name"));
    }

    @Test
    @DisplayName("库里已经有一行就完全按库里的值来：出厂默认只服务于从没配过的安装")
    void existingRowWinsOverDefaults() {
        LoginPageConfigEntity existing = new LoginPageConfigEntity();
        existing.setTenantId(3L);
        existing.setPageType("REGISTER");
        existing.setAllowSelfRegister(0);
        existing.setRegisterNeedVerify(0);
        // 管理员在本页拨过自动激活：库里存的那一份是选择，出厂默认不许把它拨回去
        existing.setRegisterAutoActivate(1);
        existing.setRegisterFields(null);
        when(pageMapper.selectOne(any())).thenReturn(existing);

        LoginPageConfigEntity entity = service.effective(3L, "REGISTER");

        assertEquals(Integer.valueOf(0), entity.getAllowSelfRegister());
        assertEquals(Integer.valueOf(0), entity.getRegisterNeedVerify());
        assertEquals(Integer.valueOf(1), entity.getRegisterAutoActivate());
        assertNull(entity.getRegisterFields());
    }

    private static List<Map<String, Object>> fields(LoginPageConfigEntity entity) {
        assertNotNull(entity.getRegisterFields(), "注册页出厂默认必须带字段定义，否则核验通道推不出来");
        List<Map<String, Object>> parsed = JsonUtils.parse(entity.getRegisterFields(),
                new TypeReference<>() {
                });
        assertNotNull(parsed);
        return parsed;
    }
}
