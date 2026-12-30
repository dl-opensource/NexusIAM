package com.nexusiam.sdk.model;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nexusiam.sdk.Mappers;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 使用服务端真实形态的 JSON 反序列化 SDK 模型。
 *
 * <p>方法为反序列化后再序列化并比对字段数量。SDK 的 mapper 配置了跳过 null，
 * 任一字段未映射时输出 JSON 会缺少一个键。该方式比逐个断言 accessor 更简洁，
 * 也比仅校验不抛异常更能发现问题：字段名错误时 Jackson 静默丢弃字段。</p>
 */
class ModelContractTest {

    private static final ObjectMapper MAPPER = Mappers.create(null);

    private static int fieldCount(Object value) {
        JsonNode node = MAPPER.valueToTree(value);
        return node.size();
    }

    @Test
    void 用户模型的四十二个字段全部能映射() throws Exception {
        String json = """
                {
                  "id": 1, "uuid": "u-1", "tenantId": 7, "tenantCode": "hzy", "username": "zhang.san",
                  "email": "z***@example.com", "emailVerified": true,
                  "mobile": "138****8888", "mobileVerified": true, "mobileCountryCode": "+86",
                  "nickname": "张三", "displayName": "张三", "realName": "张三", "avatar": "https://a/b.png",
                  "gender": "MALE", "birthDate": "1990-01-02",
                  "locale": "zh-CN", "timezone": "Asia/Shanghai",
                  "employeeNo": "E001", "jobTitle": "工程师",
                  "hireDate": "2020-03-01", "leaveDate": null,
                  "primaryOrgId": 21, "primaryOrgName": "研发部",
                  "status": "ACTIVE", "userType": "EMPLOYEE", "platformAdmin": false,
                  "passwordChangedAt": "2026-01-01T10:00:00", "passwordExpiredAt": "2026-07-01T10:00:00",
                  "mustChangePassword": false, "failedLoginCount": 0,
                  "lockedUntil": null, "lastLoginAt": "2026-10-30T09:00:00", "lastLoginIp": "10.0.0.1",
                  "mfaEnabled": true, "mfaEnrolledFactors": "TOTP",
                  "externalId": "ext-1", "idSourceId": 3,
                  "attributes": {"dept": "R&D"}, "remark": "备注",
                  "createdAt": "2026-01-01T10:00:00", "updatedAt": "2026-10-30T09:00:00"
                }""";

        UserVO user = MAPPER.readValue(json, UserVO.class);

        assertThat(user.username()).isEqualTo("zhang.san");
        assertThat(user.birthDate()).hasToString("1990-01-02");
        assertThat(user.lastLoginAt()).hasToString("2026-10-30T09:00");
        assertThat(user.attributes()).containsEntry("dept", "R&D");
        // 42 个字段中仅 leaveDate / lockedUntil 为 null，其余均应出现在输出中
        assertThat(fieldCount(user)).isEqualTo(40);
    }

    @Test
    void 租户的isDefault不会被Jackson的is前缀规则改名() throws Exception {
        String json = """
                {"id":1,"code":"hzy","name":"杭州院","displayName":"杭州院","status":"ACTIVE",
                 "plan":"ENTERPRISE","defaultLocale":"zh-CN","domain":"hzy.nxi.local",
                 "contactEmail":"a@b.c","contactPhone":"0571-1","isDefault":true,
                 "federationEnabled":false,"maxUsers":500,"maxApps":20, "maxStorageBytes":10737418240,
                 "maxApiRpm":6000,"expireAt":"2030-01-01T00:00:00",
                 "expired":false,"daysToExpire":1435,"portalUrl":"http://localhost:8080/t/hzy",
                 "remark":"r","createdAt":"2026-01-01T00:00:00","updatedAt":"2026-01-01T00:00:00"}""";

        TenantVO tenant = MAPPER.readValue(json, TenantVO.class);

        assertThat(tenant.isDefault()).isTrue();
        assertThat(tenant.maxStorageBytes()).isEqualTo(10_737_418_240L);
        assertThat(MAPPER.writeValueAsString(tenant))
                .as("序列化时同样必须使用 isDefault，否则服务端无法读取")
                .contains("\"isDefault\":true");
        // 四项配额（用户数 / 应用数 / 存储量 / 接口速率）加上原有 16 项，再加上 expired / daysToExpire / portalUrl
        assertThat(fieldCount(tenant)).isEqualTo(23);
    }

    @Test
    void 组成员模型的十个字段全部能映射() throws Exception {
        String json = """
                {"userId":1,"tenantId":7,"tenantCode":"hzy","username":"zhang.san",
                 "displayName":"张三","email":"z***@example.com",
                 "status":"ACTIVE","source":"MANUAL","expireAt":"2027-01-01T00:00:00",
                 "joinedAt":"2026-01-01T00:00:00"}""";

        UserGroupVO.MemberVO member = MAPPER.readValue(json, UserGroupVO.MemberVO.class);

        assertThat(member.status()).isEqualTo("ACTIVE");
        assertThat(member.tenantCode()).isEqualTo("hzy");
        assertThat(fieldCount(member)).isEqualTo(10);
    }

    @Test
    @SuppressWarnings("unchecked")
    void 动态组规则保持原样不被强类型化() throws Exception {
        String json = """
                {"id":1,"tenantId":7,"code":"g1","name":"未激活用户","description":null,
                 "type":"DYNAMIC","ruleExpression":"status = 'PENDING'",
                 "ruleJson":{"logic":"AND","nodes":[{"field":"status","operator":"EQ","value":"PENDING"}]},
                 "refreshIntervalMinutes":30,"lastSyncAt":null,"memberCount":12,"status":"ACTIVE",
                 "createdAt":"2026-01-01T00:00:00","updatedAt":"2026-01-01T00:00:00"}""";

        UserGroupVO group = MAPPER.readValue(json, UserGroupVO.class);

        Map<String, Object> rule = (Map<String, Object>) group.ruleJson();
        assertThat(rule).containsKey("nodes");
    }

    @Test
    void 权限点树的嵌套结构能完整映射() throws Exception {
        String json = """
                [{"module":"身份","total":2,"resources":[
                   {"resource":"user","total":2,"permissions":[
                     {"id":1,"tenantId":0,"tenantCode":"platform","appId":0,"code":"user:read","name":"读用户","description":null,
                      "resourceType":"API","resourcePattern":"/users/**","action":"read","category":"IDENTITY",
                      "riskLevel":"LOW","status":"ACTIVE","builtin":true,"platform":true,
                      "createdAt":"2026-01-01T00:00:00","updatedAt":"2026-01-01T00:00:00"}
                   ]}]}]""";

        PermissionTreeVO[] tree = MAPPER.readValue(json, PermissionTreeVO[].class);

        assertThat(tree).hasSize(1);
        assertThat(tree[0].resources()).hasSize(1);
        assertThat(tree[0].resources().get(0).permissions()).hasSize(1);
        assertThat(tree[0].resources().get(0).permissions().get(0).code()).isEqualTo("user:read");
    }

    @Test
    void 角色权限覆盖结果只带差异() throws Exception {
        BindingDiff diff = MAPPER.readValue("{\"granted\":[\"user:read\"],\"revoked\":[]}", BindingDiff.class);

        assertThat(diff.granted()).containsExactly("user:read");
        assertThat(diff.revoked()).isEmpty();
        assertThat(diff.isEmpty()).isFalse();
    }

    @Test
    void 角色权限查询结果同时带角色号与权限全集() throws Exception {
        String json = """
                {"roleId":41,"permissions":[
                  {"id":1,"tenantId":7,"tenantCode":"hzy","appId":0,"code":"user:read","name":"读用户","description":null,
                   "resourceType":"API","resourcePattern":"/users/**","action":"read","category":"IDENTITY",
                   "riskLevel":"LOW","status":"ACTIVE","builtin":false,"platform":false,
                   "createdAt":"2026-01-01T00:00:00","updatedAt":"2026-01-01T00:00:00"}]}""";

        RolePermissionsView view = MAPPER.readValue(json, RolePermissionsView.class);

        assertThat(view.roleId()).isEqualTo(41L);
        assertThat(view.permissions()).extracting(PermissionVO::code).containsExactly("user:read");
    }

    @Test
    void 服务端新增字段不会让SDK反序列化失败() throws Exception {
        UserVO user = MAPPER.readValue("""
                {"id":1,"username":"a","brandNewFieldFromFuture":"x"}""", UserVO.class);

        assertThat(user.id()).isEqualTo(1L);
    }
}
