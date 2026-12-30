package com.nexusiam.sync.scim;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * {@link ScimBulkService} 的批量语义与租户口径。
 *
 * <p>这里覆盖的不是「能否执行成功」，而是「执行失败时结果是否真实」：</p>
 * <ul>
 *   <li>不原子——一条失败不能回滚其余已写入的条，也不能让失败条表现为成功；</li>
 *   <li>整体前置拒绝——超限与越权必须发生在任何一次写入之前，否则客户端重试会把已生效的写入再做一遍；</li>
 *   <li>bulkId 引用——引用不到就明确失败，绝不能退化成「恰好存在的另一个主键」，那是跨资源错写；</li>
 *   <li>租户同源——批内每条子操作的 tenantId 只能来自凭证本身。</li>
 * </ul>
 */
class ScimBulkServiceTest {

    private static final long TENANT = 42L;

    private ScimUserService userService;
    private ScimGroupService groupService;
    private ScimGuard guard;
    private ScimBulkService service;

    @BeforeEach
    void setUp() {
        userService = mock(ScimUserService.class);
        groupService = mock(ScimGroupService.class);
        guard = mock(ScimGuard.class);
        service = new ScimBulkService(userService, groupService, guard);
        when(guard.parseId(anyString(), anyString())).thenAnswer(call ->
                Long.parseLong(((String) call.getArgument(0)).trim()));
        when(userService.create(anyLong(), any(), anyString(), any()))
                .thenReturn(document(ScimConstants.RESOURCE_TYPE_USER, "101"));
        when(groupService.create(anyLong(), any(), any()))
                .thenReturn(document(ScimConstants.RESOURCE_TYPE_GROUP, "201"));
    }

    // ============================== 逐条执行 ==============================

    @Test
    @DisplayName("混合批按顺序逐条执行，成功条各带自己的状态与 location")
    void mixedBatchRunsEveryOperation() {
        Map<String, Object> request = request(List.of(
                post("/Users", "u1", userPayload("zhangsan")),
                post("/Groups", "g1", Map.of("displayName", "研发")),
                delete("/Groups/201")));

        List<Map<String, Object>> results = operations(service.bulk(TENANT, request, "scim", null, -1));

        assertEquals(3, results.size());
        assertEquals("201", results.get(0).get("status"));
        assertEquals("101", results.get(0).get("id"));
        assertEquals("/scim/v2/Users/101", results.get(0).get("location"));
        assertEquals("u1", results.get(0).get("bulkId"));
        assertEquals("204", results.get(2).get("status"));
        assertTrue(!results.get(2).containsKey("response"), "DELETE 成功没有响应体");
        verify(guard).requirePermission(ScimConstants.PERM_USER_WRITE);
        verify(guard).requirePermission(ScimConstants.PERM_GROUP_WRITE);
        verify(guard).requirePermission(ScimConstants.PERM_GROUP_DELETE);
    }

    @Test
    @DisplayName("一条失败只标记那一条：既不回滚前面的成功，也不阻止后面的执行")
    void failureIsScopedToOneOperationAndBatchStaysNonAtomic() {
        when(userService.create(anyLong(), any(), anyString(), any()))
                .thenReturn(document(ScimConstants.RESOURCE_TYPE_USER, "101"))
                .thenThrow(ScimException.uniqueness("userName already taken"));
        Map<String, Object> request = request(List.of(
                post("/Users", "u1", userPayload("first")),
                post("/Users", "u2", userPayload("second")),
                delete("/Users/101")));

        List<Map<String, Object>> results = operations(service.bulk(TENANT, request, "scim", null, -1));

        assertEquals("201", results.get(0).get("status"));
        assertEquals("409", results.get(1).get("status"));
        Map<String, Object> error = cast(results.get(1).get("response"));
        assertEquals(List.of(ScimConstants.MSG_ERROR), error.get("schemas"));
        assertEquals(ScimConstants.TYPE_UNIQUENESS, error.get("scimType"));
        assertEquals("409", error.get("status"));
        verify(userService).delete(TENANT, 101L, "scim");
        assertEquals(3, results.size());
    }

    @Test
    @DisplayName("fail=true 时首个失败之后的子操作一律不再执行，并逐条说明原因")
    void failFlagHaltsRemainingOperations() {
        Map<String, Object> request = request(List.of(
                delete("/Users/999"), post("/Users", "u2", userPayload("second"))));
        request.put("fail", true);
        doThrow(ScimException.notFound("User 999 not found"))
                .when(userService).delete(anyLong(), anyLong(), anyString());

        List<Map<String, Object>> results = operations(service.bulk(TENANT, request, "scim", null, -1));

        assertEquals("404", results.get(0).get("status"));
        assertEquals("400", results.get(1).get("status"));
        assertTrue(String.valueOf(cast(results.get(1).get("response")).get("detail")).contains("Not executed"));
        verify(userService, never()).create(anyLong(), any(), anyString(), any());
    }

    // ============================== 整体前置拒绝 ==============================

    @Test
    @DisplayName("条数超限：整批 413，且一条都没执行")
    void tooManyOperationsRejectWholeBatchBeforeAnyWrite() {
        List<Map<String, Object>> items = new ArrayList<>();
        for (int i = 0; i <= ScimConstants.MAX_BULK_OPERATIONS; i++) {
            items.add(delete("/Users/" + i));
        }

        ScimException e = assertThrows(ScimException.class,
                () -> service.bulk(TENANT, request(items), "scim", null, -1));

        assertEquals(413, e.getStatus());
        assertEquals(ScimConstants.TYPE_TOO_MANY, e.getScimType());
        verifyNoInteractions(userService, groupService);
    }

    @Test
    @DisplayName("条数刚好等于上限可以执行；字节超限同样整批拒绝")
    void limitsMatchWhatDiscoveryAdvertises() {
        List<Map<String, Object>> items = new ArrayList<>();
        for (int i = 0; i < ScimConstants.MAX_BULK_OPERATIONS; i++) {
            items.add(delete("/Users/" + i));
        }
        assertEquals(ScimConstants.MAX_BULK_OPERATIONS,
                operations(service.bulk(TENANT, request(items), "scim", null, -1)).size());

        ScimException e = assertThrows(ScimException.class, () -> service.bulk(TENANT, request(
                List.of(delete("/Users/1"))), "scim", null, ScimConstants.MAX_BULK_PAYLOAD_BYTES + 1L));
        assertEquals(413, e.getStatus());
    }

    @Test
    @DisplayName("伪造的 Content-Length 绕不过字节上限：判定取声明长度与实际序列化长度的大者")
    void oversizedPayloadIsStillRejectedWhenContentLengthLies() {
        Map<String, Object> payload = userPayload("zhangsan");
        payload.put("title", "x".repeat(ScimConstants.MAX_BULK_PAYLOAD_BYTES + 16));

        ScimException e = assertThrows(ScimException.class, () -> service.bulk(TENANT,
                request(List.of(post("/Users", "u1", payload))), "scim", null, 64L));

        assertEquals(413, e.getStatus());
        verifyNoInteractions(userService, groupService);
    }

    @Test
    @DisplayName("服务发现广告的 bulk 能力与实现阈值同源")
    void discoveryAdvertisesTheSameBulkLimits() {
        Map<String, Object> bulk = cast(ScimDiscovery.serviceProviderConfig().get("bulk"));

        assertEquals(Boolean.TRUE, bulk.get("supported"));
        assertEquals(Integer.valueOf(ScimConstants.MAX_BULK_OPERATIONS), bulk.get("maxOperations"));
        assertEquals(Integer.valueOf(ScimConstants.MAX_BULK_PAYLOAD_BYTES), bulk.get("maxPayloadSize"));
    }

    @Test
    @DisplayName("批里有一条越权：整批 403，不给它「先把别的写完」的机会")
    void missingPermissionRejectsWholeBatch() {
        doThrow(ScimException.forbidden("Insufficient privilege, required permission: group:delete"))
                .when(guard).requirePermission(ScimConstants.PERM_GROUP_DELETE);

        ScimException e = assertThrows(ScimException.class, () -> service.bulk(TENANT, request(List.of(
                post("/Users", "u1", userPayload("zhangsan")),
                delete("/Groups/7"))), "scim", null, -1));

        assertEquals(403, e.getStatus());
        verifyNoInteractions(userService, groupService);
    }

    @Test
    @DisplayName("报文无法解析（未知 method / 无法定位资源）属于语法错，整批返回 400")
    void malformedRequestFailsWholeBatch() {
        Map<String, Object> unknownMethod = new LinkedHashMap<>();
        unknownMethod.put("method", "MERGE");
        unknownMethod.put("path", "/Users");

        assertEquals(400, assertThrows(ScimException.class,
                () -> service.bulk(TENANT, request(List.of(unknownMethod)), "scim", null, -1)).getStatus());
        assertEquals(400, assertThrows(ScimException.class, () -> service.bulk(TENANT, request(List.of(
                delete("/Roles/1"))), "scim", null, -1)).getStatus());
        verifyNoInteractions(userService, groupService);
    }

    // ============================== bulkId 引用 ==============================

    @Test
    @DisplayName("同批创建的 User 可以被后续的 Group 成员引用，value 换成主键、$ref 换成规范内路径")
    void bulkIdReferenceResolvesInsideData() {
        Map<String, Object> member = new LinkedHashMap<>();
        member.put("value", "u1");
        member.put("$ref", "bulkId:u1");
        Map<String, Object> groupPayload = new LinkedHashMap<>();
        groupPayload.put("displayName", "研发");
        groupPayload.put("members", new ArrayList<>(List.of(member)));

        List<Map<String, Object>> results = operations(service.bulk(TENANT, request(List.of(
                post("/Users", "u1", userPayload("zhangsan")),
                post("/Groups", "g1", groupPayload))), "scim", null, -1));

        assertEquals("201", results.get(1).get("status"));
        ArgumentCaptor<Map<String, Object>> captor = ArgumentCaptor.forClass(Map.class);
        verify(groupService).create(eq(TENANT), captor.capture(), any());
        Map<String, Object> resolvedMember = cast(castList(captor.getValue().get("members")).get(0));
        assertEquals("101", resolvedMember.get("value"));
        assertEquals("/scim/v2/Users/101", resolvedMember.get("$ref"));
    }

    @Test
    @DisplayName("href 里的 {token} 与裸 token 都能定位到同批创建的资源")
    void bulkIdReferenceResolvesInTargetPosition() {
        List<Map<String, Object>> results = operations(service.bulk(TENANT, request(List.of(
                post("/Users", "u1", userPayload("zhangsan")),
                patch("/Users/{u1}", Map.of("schemas", List.of(ScimConstants.MSG_PATCH_OP), "Operations",
                        List.of(Map.of("op", "replace", "value", Map.of("active", false))))),
                delete("/Users/u1"))), "scim", "https://idp.example.com", -1));

        assertEquals("200", results.get(1).get("status"));
        assertEquals("204", results.get(2).get("status"));
        verify(userService).patch(eq(TENANT), eq(101L), any(), eq("scim"), eq("https://idp.example.com"));
        verify(userService).delete(TENANT, 101L, "scim");
    }

    @Test
    @DisplayName("纯数字的 bulkId 不会被当成引用：裸数字永远是真实主键")
    void numericBulkIdIsNotMistakenForAnExistingId() {
        Map<String, Object> member = new LinkedHashMap<>();
        member.put("value", "999");
        Map<String, Object> groupPayload = new LinkedHashMap<>();
        groupPayload.put("displayName", "研发");
        groupPayload.put("members", new ArrayList<>(List.of(member)));

        service.bulk(TENANT, request(List.of(
                post("/Users", "999", userPayload("zhangsan")),
                post("/Groups", "g1", groupPayload))), "scim", null, -1);

        ArgumentCaptor<Map<String, Object>> captor = ArgumentCaptor.forClass(Map.class);
        verify(groupService).create(eq(TENANT), captor.capture(), any());
        assertEquals("999", cast(castList(captor.getValue().get("members")).get(0)).get("value"),
                "把真实主键 999 改写成别的资源，就是一次静默的错写");
    }

    @Test
    @DisplayName("引用创建失败的资源：依赖它的子操作明确失败，绝不退化成另一个 id")
    void brokenBulkIdReferenceFailsLoudly() {
        when(userService.create(anyLong(), any(), anyString(), any()))
                .thenThrow(ScimException.uniqueness("userName already taken"));

        List<Map<String, Object>> results = operations(service.bulk(TENANT, request(List.of(
                post("/Users", "u1", userPayload("zhangsan")),
                delete("/Users/u1"))), "scim", null, -1));

        assertEquals("400", results.get(1).get("status"));
        String detail = String.valueOf(cast(results.get(1).get("response")).get("detail"));
        assertTrue(detail.contains("Unresolved bulkId reference 'u1'"), detail);
        assertTrue(detail.contains("the referenced operation failed"), detail);
        verify(userService, never()).delete(anyLong(), anyLong(), anyString());
    }

    // ============================== 租户同源 ==============================

    @Test
    @DisplayName("批内每条子操作的租户都来自凭证，报文里写别的 tenantId 也没用")
    void everySubOperationUsesTheCredentialTenant() {
        Map<String, Object> payload = userPayload("zhangsan");
        payload.put("tenantId", 1);

        service.bulk(TENANT, request(List.of(
                post("/Users", "u1", payload),
                delete("/Groups/7"))), "scim", null, -1);

        verify(userService).create(eq(TENANT), any(), eq("scim"), any());
        verify(groupService).delete(TENANT, 7L);
    }

    // ============================== 夹具 ==============================

    private static Map<String, Object> request(List<Map<String, Object>> items) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("schemas", List.of(ScimConstants.MSG_BULK_REQUEST));
        request.put("Operations", new ArrayList<>(items));
        return request;
    }

    private static Map<String, Object> post(String path, String bulkId, Map<String, Object> data) {
        Map<String, Object> operation = new LinkedHashMap<>();
        operation.put("method", "POST");
        operation.put("path", path);
        operation.put("bulkId", bulkId);
        operation.put("data", data);
        return operation;
    }

    private static Map<String, Object> patch(String path, Map<String, Object> data) {
        Map<String, Object> operation = new LinkedHashMap<>();
        operation.put("method", "PATCH");
        operation.put("path", path);
        operation.put("data", data);
        return operation;
    }

    private static Map<String, Object> delete(String path) {
        Map<String, Object> operation = new LinkedHashMap<>();
        operation.put("method", "DELETE");
        operation.put("path", path);
        return operation;
    }

    private static Map<String, Object> userPayload(String userName) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("schemas", List.of(ScimConstants.SCHEMA_CORE_USER));
        payload.put("userName", userName);
        return payload;
    }

    private static Map<String, Object> document(String resourceType, String id) {
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("resourceType", resourceType);
        meta.put("location", ScimConstants.BASE_PATH + "/" + plural(resourceType) + "/" + id);
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("id", id);
        document.put("meta", meta);
        return document;
    }

    private static String plural(String resourceType) {
        return ScimConstants.RESOURCE_TYPE_GROUP.equals(resourceType) ? "Groups" : "Users";
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> operations(Map<String, Object> response) {
        return (List<Map<String, Object>>) response.get("Operations");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> cast(Object node) {
        return (Map<String, Object>) node;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> castList(Object node) {
        return (List<Object>) node;
    }
}
