package com.nexusiam.sdk;

import com.nexusiam.sdk.model.AppListVO;
import com.nexusiam.sdk.model.AppQuery;
import com.nexusiam.sdk.model.DeleteOptions;
import com.nexusiam.sdk.model.DirectoryGroupMemberVO;
import com.nexusiam.sdk.model.DirectoryPermissionTreeVO;
import com.nexusiam.sdk.model.DirectoryQuery;
import com.nexusiam.sdk.model.DirectoryRolePermissionVO;
import com.nexusiam.sdk.model.DirectoryUserOrgVO;
import com.nexusiam.sdk.model.GroupMemberRequest;
import com.nexusiam.sdk.model.OrgSaveRequest;
import com.nexusiam.sdk.model.OrgTreeQuery;
import com.nexusiam.sdk.model.OrgVO;
import com.nexusiam.sdk.model.PageQuery;
import com.nexusiam.sdk.model.PermissionQuery;
import com.nexusiam.sdk.model.PermissionSaveRequest;
import com.nexusiam.sdk.model.PermissionTreeVO;
import com.nexusiam.sdk.model.PermissionVO;
import com.nexusiam.sdk.model.RolePermissionBindRequest;
import com.nexusiam.sdk.model.RoleQuery;
import com.nexusiam.sdk.model.RoleSaveRequest;
import com.nexusiam.sdk.model.RoleVO;
import com.nexusiam.sdk.model.StatusChangeRequest;
import com.nexusiam.sdk.model.TenantQuery;
import com.nexusiam.sdk.model.TenantVO;
import com.nexusiam.sdk.model.UserCreateRequest;
import com.nexusiam.sdk.model.UserGroupQuery;
import com.nexusiam.sdk.model.UserGroupSaveRequest;
import com.nexusiam.sdk.model.UserGroupVO;
import com.nexusiam.sdk.model.UserOrgBindRequest;
import com.nexusiam.sdk.model.UserQuery;
import com.nexusiam.sdk.model.UserUpdateRequest;
import com.nexusiam.sdk.model.UserVO;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 基于服务端源码进行字段漂移比对。
 *
 * <p>{@code ModelContractTest} 使用手写 JSON 样本，仅能证明 SDK 可解析该样本。
 * 服务端新增字段或改名时样本不会同步变化，两侧均不报错，该字段会静默为 null 或静默不上送。
 * 本测试直接读取服务端 DTO 源码，对字段名集合做双向比对，
 * 任一侧多出或缺少字段即失败。</p>
 *
 * <p>SDK 作为独立构件分发时使用方没有服务端源码，目录不存在则整体跳过，
 * 不阻塞下游构建；在本仓库内执行时必定运行。可通过 {@code -Dnexusiam.serverSource=...}
 * 显式指定源码根目录。</p>
 */
class FieldDriftTest {

    /** 服务端为 Lombok 实体，字段形式为 {@code private Type name = 默认值;}。 */
    private static final Pattern SERVER_FIELD = Pattern.compile(
            "^\\s+private\\s+(?!static\\b)[\\w.$]+(?:<[^;=]*>)?(?:\\[\\])?\\s+(\\w+)\\s*(?:=[^;]*)?;",
            Pattern.MULTILINE);

    private static final Path SERVER_SOURCE = locateServerSource();

    private static final String PAGE_QUERY = "common/api/PageQuery.java";

    /** 一个 SDK 类型及其在服务端对应的源码文件（查询条件需连同父类 PageQuery 一起比对）。 */
    private record Mirror(Class<?> sdkType, List<String> serverFiles) {

        static Mirror of(Class<?> sdkType, String... serverFiles) {
            return new Mirror(sdkType, List.of(serverFiles));
        }
    }

    private static final List<Mirror> VIEWS = List.of(
            Mirror.of(UserVO.class, "identity/dto/UserVO.java"),
            Mirror.of(OrgVO.class, "identity/dto/OrgVO.java"),
            Mirror.of(UserGroupVO.class, "identity/dto/UserGroupVO.java"),
            Mirror.of(TenantVO.class, "identity/dto/TenantVO.java"),
            Mirror.of(RoleVO.class, "authz/vo/RoleVO.java"),
            Mirror.of(PermissionVO.class, "authz/vo/PermissionVO.java"),
            Mirror.of(PermissionTreeVO.class, "authz/vo/PermissionTreeVO.java"),
            Mirror.of(AppListVO.class, "app/vo/AppListVO.java"),
            Mirror.of(DirectoryPermissionTreeVO.class, "openapi/vo/DirectoryPermissionTreeVO.java"),
            Mirror.of(DirectoryUserOrgVO.class, "openapi/vo/DirectoryUserOrgVO.java"),
            Mirror.of(DirectoryGroupMemberVO.class, "openapi/vo/DirectoryGroupMemberVO.java"),
            Mirror.of(DirectoryRolePermissionVO.class, "openapi/vo/DirectoryRolePermissionVO.java"));

    private static final List<Mirror> REQUESTS = List.of(
            Mirror.of(UserCreateRequest.class, "identity/dto/UserCreateRequest.java"),
            Mirror.of(UserUpdateRequest.class, "identity/dto/UserUpdateRequest.java"),
            Mirror.of(UserOrgBindRequest.class, "identity/dto/UserOrgBindRequest.java"),
            Mirror.of(StatusChangeRequest.class, "identity/dto/StatusChangeRequest.java"),
            Mirror.of(OrgSaveRequest.class, "identity/dto/OrgSaveRequest.java"),
            Mirror.of(UserGroupSaveRequest.class, "identity/dto/UserGroupSaveRequest.java"),
            Mirror.of(GroupMemberRequest.class, "identity/dto/GroupMemberRequest.java"),
            Mirror.of(RoleSaveRequest.class, "authz/dto/RoleSaveRequest.java"),
            Mirror.of(PermissionSaveRequest.class, "authz/dto/PermissionSaveRequest.java"),
            Mirror.of(RolePermissionBindRequest.class, "authz/dto/RolePermissionBindRequest.java"),
            Mirror.of(DeleteOptions.class, "openapi/dto/OpenApiDeleteOptions.java"));

    private static final List<Mirror> QUERIES = List.of(
            Mirror.of(PageQuery.class, PAGE_QUERY),
            Mirror.of(UserQuery.class, "identity/dto/UserQuery.java", PAGE_QUERY),
            Mirror.of(UserGroupQuery.class, "openapi/dto/OpenApiGroupQuery.java", PAGE_QUERY),
            Mirror.of(TenantQuery.class, "openapi/dto/OpenApiTenantQuery.java", PAGE_QUERY),
            Mirror.of(RoleQuery.class, "authz/dto/RoleQuery.java", PAGE_QUERY),
            Mirror.of(PermissionQuery.class, "authz/dto/PermissionQuery.java", PAGE_QUERY),
            Mirror.of(AppQuery.class, "app/dto/AppQuery.java", PAGE_QUERY),
            Mirror.of(OrgTreeQuery.class, "openapi/dto/OpenApiOrgTreeQuery.java"),
            Mirror.of(DirectoryQuery.class, "openapi/dto/DirectoryQuery.java"));

    @Test
    void 返给调用方的视图字段与服务端一致() {
        assertAllMirror(VIEWS);
    }

    @Test
    void 上送请求体的字段与服务端一致() {
        assertAllMirror(REQUESTS);
    }

    @Test
    void 查询条件的字段与服务端一致() {
        assertAllMirror(QUERIES);
    }

    private static void assertAllMirror(List<Mirror> mirrors) {
        Path root = requireServerSource();
        List<String> drifted = new ArrayList<>();

        for (Mirror mirror : mirrors) {
            Set<String> sdkFields = sdkFieldNames(mirror.sdkType());
            Set<String> serverFields = new TreeSet<>();

            for (String file : mirror.serverFiles()) {
                Path path = root.resolve(file);
                assertThat(Files.isRegularFile(path))
                        .as("服务端 DTO 已移动或改名：%s", path)
                        .isTrue();

                Set<String> parsed = serverFieldNames(path);
                assertThat(parsed)
                        .as("未能从 %s 解析出字段，需检查该文件的声明形式是否变更", file)
                        .isNotEmpty();
                serverFields.addAll(parsed);
            }

            Set<String> missing = new TreeSet<>(serverFields);
            missing.removeAll(sdkFields);
            Set<String> extra = new TreeSet<>(sdkFields);
            extra.removeAll(serverFields);

            if (!missing.isEmpty() || !extra.isEmpty()) {
                drifted.add("%s（服务端 %s）: SDK 缺少 %s，SDK 多出 %s".formatted(
                        mirror.sdkType().getSimpleName(), mirror.serverFiles(), missing, extra));
            }
        }

        assertThat(drifted)
                .as("SDK 模型与服务端 DTO 已漂移，按上述差异补齐或删除字段")
                .isEmpty();
    }

    private static Path requireServerSource() {
        Assumptions.assumeTrue(SERVER_SOURCE != null,
                "找不到服务端源码目录，跳过字段漂移比对（SDK 作为独立构件分发时属正常）");
        return SERVER_SOURCE;
    }

    private static Path locateServerSource() {
        List<Path> candidates = new ArrayList<>();
        String override = System.getProperty("nexusiam.serverSource");
        if (override != null && !override.isBlank()) {
            candidates.add(Path.of(override));
        }
        Path relative = Path.of("..", "server", "src", "main", "java", "com", "nexusiam");
        candidates.add(relative);
        candidates.add(Path.of("server", "src", "main", "java", "com", "nexusiam"));

        for (Path candidate : candidates) {
            if (Files.isDirectory(candidate)) {
                return candidate.toAbsolutePath().normalize();
            }
        }
        return null;
    }

    /**
     * SDK 侧的字段名：record 取组件名，普通类取声明的实例字段名，同时收集嵌套类型
     * （{@code MemberVO}、{@code ResourceNode}、{@code GroupRuleNode} 与服务端
     * 内部类同构），并沿父类链向上遍历，使查询条件类包含 {@code PageQuery} 的字段。
     */
    private static Set<String> sdkFieldNames(Class<?> type) {
        Set<String> names = new TreeSet<>();
        collectSdkFields(type, names);
        return names;
    }

    private static void collectSdkFields(Class<?> type, Set<String> names) {
        if (type == null || type == Object.class || type == Record.class) {
            return;
        }
        if (type.isRecord()) {
            for (RecordComponent component : type.getRecordComponents()) {
                names.add(component.getName());
            }
        } else {
            for (Field field : type.getDeclaredFields()) {
                if (!Modifier.isStatic(field.getModifiers()) && !field.isSynthetic()) {
                    names.add(field.getName());
                }
            }
        }
        for (Class<?> nested : type.getDeclaredClasses()) {
            collectSdkFields(nested, names);
        }
        collectSdkFields(type.getSuperclass(), names);
    }

    private static Set<String> serverFieldNames(Path file) {
        String source;
        try {
            source = Files.readString(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }

        Set<String> names = new TreeSet<>();
        Matcher matcher = SERVER_FIELD.matcher(source);
        while (matcher.find()) {
            names.add(matcher.group(1));
        }
        return names;
    }
}
