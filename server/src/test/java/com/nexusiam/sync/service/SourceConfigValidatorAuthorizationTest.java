package com.nexusiam.sync.service;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.sync.connector.ConnectorRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * DATABASE 身份源三个授权查询（{@code roleQuery} / {@code permissionQuery} /
 * {@code rolePermissionQuery}）与三个列映射的保存期校验。
 *
 * <p>两个方向都要盯：</p>
 * <ul>
 *   <li><b>不能放过</b>：这三条语句会被原样发到<b>客户方的</b>数据库上执行，读侧唯一的安全边界
 *       就是「必须是单条只读查询」。漏掉这道校验，管理员在授权查询里写一句 DELETE 就会在别人的
 *       权威库里删数据，而且不可逆（DATABASE 连接器的 {@code remoteDelete} 恒为假，
 *       说的是 IAM 不主动删客户的行，拦不住客户自己把删除语句配进来）。</li>
 *   <li><b>不能收得太紧</b>：三个键都是可选的，一个都不配是完全合法的状态。把它们当必填，
 *       等于让所有既有的 DATABASE 身份源在下次编辑保存时全线失败。</li>
 * </ul>
 */
class SourceConfigValidatorAuthorizationTest {

    private static final String TYPE = "DATABASE";

    private SourceConfigValidator validator;

    @BeforeEach
    void setUp() {
        ConnectorRegistry registry = mock(ConnectorRegistry.class);
        when(registry.supports(anyString())).thenReturn(true);
        validator = new SourceConfigValidator(registry);
    }

    @Test
    @DisplayName("三个授权查询都不配是合法状态：连接器只同步用户与组织")
    void authorizationQueriesAreOptional() {
        assertDoesNotThrow(() -> validator.validate(TYPE, config()));
    }

    @Test
    @DisplayName("九个授权键都合法时通过：漏登记 knownKeys 会被当成未知键拒绝，功能直接不可配")
    void allAuthorizationKeysAreKnown() {
        Map<String, Object> document = config();
        document.put("roleQuery", "SELECT id, code, name FROM t_role");
        // 刻意混用别名，同时证明 *Sql 这三个别名也登记进了 knownKeys
        document.put("permissionSql", "SELECT id, code FROM t_perm");
        document.put("rolePermissionQuery", "SELECT role_id, permission_id FROM t_rp");
        document.put("roleColumnMapping", Map.of("externalId", "id", "code", "code", "name", "name"));
        document.put("permissionColumnMapping", Map.of("externalId", "id", "code", "code"));
        document.put("rolePermissionColumnMapping", Map.of("roleExternalId", "role_id"));

        assertDoesNotThrow(() -> validator.validate(TYPE, document));
    }

    @Test
    @DisplayName("roleQuery 写成 DELETE：保存期就拒绝，不许发到客户方的库上执行")
    void nonSelectRoleQueryIsRejected() {
        Map<String, Object> document = config();
        document.put("roleQuery", "DELETE FROM t_role WHERE disabled = 1");

        BizException e = assertThrows(BizException.class, () -> validator.validate(TYPE, document));

        assertEquals(ErrorCode.BAD_REQUEST, e.getErrorCode());
        assertTrue(e.getMessage().contains("roleQuery"), "消息必须指名是哪个键: " + e.getMessage());
    }

    @Test
    @DisplayName("rolePermissionQuery 同样被校验：三个查询各自独立，不能只挡住第一个")
    void rolePermissionQueryIsRejected() {
        Map<String, Object> document = config();
        document.put("rolePermissionQuery", "TRUNCATE TABLE t_role_permission");

        BizException e = assertThrows(BizException.class, () -> validator.validate(TYPE, document));

        assertTrue(e.getMessage().contains("rolePermissionQuery"), e.getMessage());
    }

    @Test
    @DisplayName("授权查询里带分号：拒绝，禁止多语句拼接")
    void semicolonIsRejected() {
        Map<String, Object> document = config();
        document.put("permissionQuery", "SELECT id FROM t_perm; DROP TABLE t_perm");

        BizException e = assertThrows(BizException.class, () -> validator.validate(TYPE, document));

        assertTrue(e.getMessage().contains("分号"), e.getMessage());
    }

    @Test
    @DisplayName("走 *Sql 别名时也照校验，且消息只提主键名，避免运维以为两个都要配")
    void aliasIsCheckedAndMessageNamesOnlyTheFirstKey() {
        Map<String, Object> document = config();
        document.put("roleSql", "UPDATE t_role SET status = 'DISABLED'");

        BizException e = assertThrows(BizException.class, () -> validator.validate(TYPE, document));

        assertTrue(e.getMessage().contains("roleQuery"), "消息应指名主键名: " + e.getMessage());
        assertFalse(e.getMessage().contains("roleSql"),
                "把两个别名一起写进消息会让运维以为要配两个: " + e.getMessage());
    }

    @Test
    @DisplayName("授权查询不参与「增量只允许一个 ?」检查：连接器对它们从不绑参数")
    void authorizationQueriesAreExemptFromThePlaceholderRule() {
        Map<String, Object> document = config();
        document.put("userQuery", "SELECT id FROM t_user WHERE updated_at > ?");
        document.put("roleQuery", "SELECT id FROM t_role WHERE updated_at > ?");
        document.put("permissionQuery", "SELECT id FROM t_perm WHERE updated_at > ?");
        document.put("rolePermissionQuery", "SELECT role_id FROM t_rp WHERE updated_at > ?");

        assertDoesNotThrow(() -> validator.validate(TYPE, document));
    }

    @Test
    @DisplayName("三个列映射必须是 JSON 对象：拒绝把行编辑器结果序列化成字符串提交")
    void columnMappingsMustBeObjects() {
        for (String key : List.of("roleColumnMapping", "permissionColumnMapping",
                "rolePermissionColumnMapping")) {
            Map<String, Object> document = config();
            document.put(key, "{\"code\":\"role_code\"}");

            BizException e = assertThrows(BizException.class, () -> validator.validate(TYPE, document), key);

            assertTrue(e.getMessage().contains(key), key + " 的消息必须指名本键: " + e.getMessage());
        }
    }

    /** 一份最小的合法 DATABASE 配置；授权相关的键由各用例按需叠加。 */
    private static Map<String, Object> config() {
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("url", "jdbc:mysql://127.0.0.1:3306/hr");
        document.put("userQuery", "SELECT id, name FROM t_user");
        return document;
    }
}
