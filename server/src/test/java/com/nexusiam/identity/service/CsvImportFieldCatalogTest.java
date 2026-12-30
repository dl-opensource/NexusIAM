package com.nexusiam.identity.service;

import com.nexusiam.meta.IamFieldOption;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

/**
 * CSV 导入表头词表的完整性。
 *
 * <p>{@code describe} 对没有描述的表头直接抛 {@code IllegalStateException}，而
 * {@code importRow} 接受的表头来自 {@link UserService#IMPORT_BASE_COLUMNS}。两份清单必须同步：
 * 只向导入器新增一列而未登记描述，字段目录接口会返回 500，管理员无法下载模板。
 * 本类固定该不变量，覆盖 {@code password_hash} 等三列。</p>
 *
 * <p>反向同样固定：不在 {@code IMPORT_BASE_COLUMNS} 中的表头会被 {@code importRow} 作为扩展属性键
 * 写入用户的 attributes。口令哈希漏登记时会以明文形态出现在自定义属性中。</p>
 */
class CsvImportFieldCatalogTest {

    private final CsvImportFieldProvider provider =
            new CsvImportFieldProvider(mock(UserAttributeService.class));

    @Test
    @DisplayName("IMPORT_BASE_COLUMNS 每一列都有描述：漏一列就让字段目录接口 500")
    void everyImportableHeaderHasADescription() {
        List<IamFieldOption> options = provider.options(null);

        Set<String> described = options.stream().map(IamFieldOption::name).collect(Collectors.toSet());
        for (String column : UserService.IMPORT_BASE_COLUMNS) {
            assertTrue(described.contains(column), "表头缺少字段描述: " + column);
        }
        assertEquals(UserService.IMPORT_BASE_COLUMNS.size(), options.size(),
                "tenantId 为 null 时不该混进扩展属性列");
    }

    @Test
    @DisplayName("口令三列都已登记为导入器专有列，不会被当成扩展属性写进 attributes")
    void passwordMigrationHeadersAreRecognised() {
        for (String column : List.of("password_hash", "password_algorithm", "password_salt")) {
            assertTrue(UserService.IMPORT_BASE_COLUMNS.contains(column),
                    "漏登记会让这一列被当成扩展属性键，口令哈希以明文形态落进 attributes: " + column);
        }
    }

    @Test
    @DisplayName("口令三列的说明写清了必填搭配与 plain 的替代路径")
    void passwordMigrationHintsCarryTheFootguns() {
        List<IamFieldOption> options = provider.options(null);
        String hashHint = hintOf(options, "password_hash");
        String algorithmHint = hintOf(options, "password_algorithm");
        String saltHint = hintOf(options, "password_salt");

        assertTrue(hashHint.contains("password_algorithm"), hashHint);
        assertTrue(hashHint.contains("initial_password"), hashHint);
        assertTrue(algorithmHint.contains("plain"), algorithmHint);
        assertTrue(saltHint.contains("pbkdf2-salt"), saltHint);
    }

    private static String hintOf(List<IamFieldOption> options, String name) {
        return options.stream().filter(option -> option.name().equals(name))
                .findFirst().orElseThrow().hint();
    }
}