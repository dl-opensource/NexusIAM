package com.nexusiam.identity.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 「控制台用户编辑表单渲染了哪些列」与「{@link UserService#FORM_CLEARABLE_FIELDS} 认哪些列可清空」
 * 必须是同一份清单（扫描式断言，不起 Spring、不连库）。
 *
 * <p>清空的前提是调用方<b>有权代表该列表态</b>：表单渲染出的输入框留空即表示清除该值，
 * 表单未渲染的列提交 null 只表示未提供该列。将后者视为前者会在每次保存时清除界面上不可见的列。
 *
 * <p>{@code avatar} 是典型例子：它在 {@link UserService#CLEARABLE_USER_FIELDS} 中，而
 * {@code UsersPage.tsx} 的编辑表单不渲染头像输入（头像经个人设置与身份源同步两条路径写入），
 * 视为可清空会使管理员每次修改备注都清除用户头像。
 *
 * <p>两个方向都要核对：表单渲染了而词表没跟上，该列清空静默失效；词表跟了而表单不渲染，
 * 该列每次编辑都被误清，后果更重。</p>
 */
class UserServiceFormFieldsTest {

    private static final String USERS_PAGE = "console/src/pages/identity/UsersPage.tsx";
    private static final String FIELDS_DECLARATION = "const fields: CrudField[] = [";

    /** 每一个字段对象都以 {@code name: '…'} 开头，所以两个 name 之间就是这一项的完整正文。 */
    private static final Pattern FIELD_NAME = Pattern.compile("name:\\s*'([^']+)'");

    /** 只在新增时渲染的列，编辑表单上看不到，因此对「编辑」这件事没有表态权。 */
    private static final String CREATE_ONLY = "mode: 'create'";

    @Test
    @DisplayName("表单渲染出来的可清空列 == FORM_CLEARABLE_FIELDS，逐项相等")
    void formClearableFieldsMatchWhatTheEditFormActuallyRenders() throws IOException {
        Set<String> rendered = new LinkedHashSet<>();
        for (String name : renderedFieldNames()) {
            if (UserService.CLEARABLE_USER_FIELDS.contains(name)) {
                rendered.add(name);
            }
        }
        assertFalse(rendered.isEmpty(), "扫描没命中任何可清空列，前端表单结构或扫描正则已经变了");
        assertEquals(rendered, UserService.FORM_CLEARABLE_FIELDS,
                "FORM_CLEARABLE_FIELDS 与编辑表单真正渲染的列不一致。"
                        + "词表里多出来的列会在每次编辑时被误清空（表单不渲染它，提交上来的 null 是「没提」不是「要清」）；"
                        + "少掉的列则永远清不掉（管理员把输入框删空、保存、刷新，值还原样在那儿）。");
    }

    @Test
    @DisplayName("avatar 不在可清空集合中：表单不渲染头像输入，视为权威留空会使每次编辑都清除头像")
    void avatarIsNeverClearableFromTheConsoleForm() throws IOException {
        assertFalse(renderedFieldNames().contains("avatar"),
                "UsersPage.tsx 已开始渲染头像输入，avatar 应重新加入 FORM_CLEARABLE_FIELDS，"
                        + "请同步删掉 UserService.without(...) 里的排除项与本测试");
        assertTrue(UserService.CLEARABLE_USER_FIELDS.contains("avatar"),
                "avatar 是 nxi_user 上可空的列，身份源同步与个人设置都要能清空它，不该从总词表里掉出去");
        assertFalse(UserService.FORM_CLEARABLE_FIELDS.contains("avatar"));
    }

    @Test
    @DisplayName("排除清单等于总词表减去表单不渲染的列，不含额外或缺失的名字")
    void formClearableFieldsAreASubsetOfTheWholeVocabulary() {
        assertTrue(UserService.CLEARABLE_USER_FIELDS.containsAll(UserService.FORM_CLEARABLE_FIELDS),
                "FORM_CLEARABLE_FIELDS 中出现 CLEARABLE_USER_FIELDS 不含的名字，"
                        + "userClearWrapper 无法识别，清空会在运行期静默成为空操作");
        Set<String> excluded = new LinkedHashSet<>(UserService.CLEARABLE_USER_FIELDS);
        excluded.removeAll(UserService.FORM_CLEARABLE_FIELDS);
        assertEquals(Set.of("avatar"), excluded,
                "被排除的列不再只有 avatar 了：新增的排除项意味着又有一列在表单上看不到，"
                        + "请把理由写进 FORM_CLEARABLE_FIELDS 的 Javadoc，否则下一个人会以为它是漏配");
    }

    @Test
    @DisplayName("mode: 'create' 的列确实被排除：上一条过滤有效")
    void createOnlyFieldsAreNotTreatedAsAuthoritativeOnEdit() throws IOException {
        List<FormField> scanned = scanForm();
        Set<String> createOnly = new LinkedHashSet<>();
        for (FormField field : scanned) {
            if (field.createOnly()) {
                createOnly.add(field.name());
            }
        }
        assertTrue(createOnly.contains("status"),
                "扫描没识别出 mode: 'create'，判据失效（status 在 UsersPage.tsx 里是只新增的）");
        for (String name : createOnly) {
            assertFalse(renderedFieldNames().contains(name), name + " 只在新增时渲染，不该被当成编辑表单的权威列");
        }
    }

    // ============================== 前端源码扫描 ==============================

    /** 编辑表单上真正渲染出来的列名，按声明顺序。 */
    private static List<String> renderedFieldNames() throws IOException {
        List<String> names = new ArrayList<>();
        for (FormField field : scanForm()) {
            if (!field.createOnly()) {
                names.add(field.name());
            }
        }
        return names;
    }

    private record FormField(String name, boolean createOnly) {
    }

    private static List<FormField> scanForm() throws IOException {
        return parse(fieldsArrayBody());
    }

    /** 截取 {@code const fields: CrudField[] = [} 到与之配对的那一行 {@code ];} 之间的正文。 */
    private static String fieldsArrayBody() throws IOException {
        List<String> lines = Files.readAllLines(consoleFile(), StandardCharsets.UTF_8);
        for (int i = 0; i < lines.size(); i++) {
            int at = lines.get(i).indexOf(FIELDS_DECLARATION);
            if (at < 0) {
                continue;
            }
            StringBuilder body = new StringBuilder();
            // 声明行 [ 之后可能还挂着第一个字段，不能整行丢掉
            body.append(lines.get(i), at + FIELDS_DECLARATION.length(), lines.get(i).length()).append('\n');
            for (int j = i + 1; j < lines.size(); j++) {
                if (lines.get(j).trim().equals("];")) {
                    return body.toString();
                }
                body.append(lines.get(j)).append('\n');
            }
            throw new AssertionError(USERS_PAGE + " 中的 fields 数组未以 ]; 结束，前端结构已变更");
        }
        throw new AssertionError(USERS_PAGE + " 中未找到 " + FIELDS_DECLARATION + "，扫描式断言无法进行");
    }

    private static List<FormField> parse(String body) {
        List<FormField> fields = new ArrayList<>();
        Matcher matcher = FIELD_NAME.matcher(body);
        int previousEnd = -1;
        String previousName = null;
        while (matcher.find()) {
            if (previousName != null) {
                // name 到下一个 name 之间正好是上一项的正文（含它自己的 mode）
                fields.add(new FormField(previousName, body.substring(previousEnd, matcher.start()).contains(CREATE_ONLY)));
            }
            previousName = matcher.group(1);
            previousEnd = matcher.start();
        }
        if (previousName != null) {
            fields.add(new FormField(previousName, body.substring(previousEnd).contains(CREATE_ONLY)));
        }
        assertFalse(fields.isEmpty(), "fields 数组里一个 name: '…' 都没扫到，正则或前端写法已经变了");
        return fields;
    }

    /**
     * 从测试的工作目录往上找 {@code console/src/…}。
     *
     * <p>surefire 的工作目录是 server 模块根，往上一层就是仓库根；
     * 向上多层查找以支持在 IDE 中将工作目录设为其它位置。定位失败即<b>失败</b>，
     * 不静默跳过：未执行的扫描式断言不构成断言。</p>
     */
    private static Path consoleFile() {
        Path dir = Path.of("").toAbsolutePath();
        for (int depth = 0; depth < 6 && dir != null; depth++, dir = dir.getParent()) {
            Path candidate = dir.resolve(USERS_PAGE);
            if (Files.exists(candidate)) {
                return candidate;
            }
        }
        throw new AssertionError("未找到 " + USERS_PAGE + "，扫描式断言无法进行");
    }
}
