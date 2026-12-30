package com.nexusiam.identity.service;

import com.nexusiam.meta.BaseUserFields;
import com.nexusiam.meta.IamFieldOption;
import com.nexusiam.meta.IamFieldProvider;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 身份源 FIELD_MERGE 策略下「允许被源覆盖的字段」词表。
 *
 * <p>名字取自 {@link UserService#MERGE_FIELDS}，也就是 {@code UserService.updateFromSource}
 * 里那些 {@code allowed(mergeFields, …)} 调用真正会读到的名字。中文名沿用 {@link BaseUserFields}，
 * 这里只补它没有的两项（{@code attributes} 与 {@code orgIds}，两者都不是 {@code nxi_user} 的单列）。</p>
 */
@Component
public class MergeFieldProvider implements IamFieldProvider {

    public static final String USAGE = "mergeField";

    /**
     * 每一条候选项都要带上的那句话。
     *
     * <p>下拉框本身已经让管理员选不错，但这个字段名同时也能绕过界面直接写进 API，
     * 而写错的后果是「配置存下了、界面上也显示着、同步跑完什么都没变」，
     * 没有第二条线索能把人引到拼写上，所以每条 hint 都把它讲明白。</p>
     */
    private static final String SILENT_TRAP = "合并字段名不在这份清单里时永远不会被合并，而且不报错、不记日志";

    /** 这两项不是 {@code nxi_user} 的单列，{@link BaseUserFields} 里没有，只能在消费方这边描述。 */
    private static final Map<String, IamFieldOption> NON_COLUMN_FIELDS = nonColumnFields();

    @Override
    public String usage() {
        return USAGE;
    }

    @Override
    public List<IamFieldOption> options(Long tenantId) {
        List<IamFieldOption> options = new ArrayList<>();
        for (String field : UserService.MERGE_FIELDS) {
            options.add(describe(field));
        }
        return options;
    }

    private IamFieldOption describe(String field) {
        IamFieldOption option = NON_COLUMN_FIELDS.containsKey(field)
                ? NON_COLUMN_FIELDS.get(field)
                : BaseUserFields.find(field);
        if (option == null) {
            // updateFromSource 新认了一个字段但没在这里登记：下拉框少一项还算小事，
            // 保存期校验会连带把它拒绝，等于新功能一上线就不可用
            throw new IllegalStateException("同步合并字段缺少描述: " + field);
        }
        String hint = option.hint();
        return option.withHint(hint == null || hint.isBlank() ? SILENT_TRAP : hint + "；" + SILENT_TRAP);
    }

    private static Map<String, IamFieldOption> nonColumnFields() {
        Map<String, IamFieldOption> map = new LinkedHashMap<>();
        map.put("attributes", IamFieldOption.of("attributes", "扩展属性（整体）",
                BaseUserFields.GROUP_CUSTOM, "textarea",
                "勾选后源系统带来的扩展属性会与库里已有的按键合并（值为 null 表示删除该键），"
                        + "再整体过一遍扩展字段校验；不勾选则扩展属性在 FIELD_MERGE 下完全不动"));
        map.put("orgIds", IamFieldOption.of("orgIds", "所属组织（整体重绑）",
                BaseUserFields.GROUP_ORG, "list",
                "与 primaryOrgId 是同一处组织写入的两个入口：勾了任意一个，源系统解析出的组织就会"
                        + "整体覆盖该用户现有的组织绑定，不是追加"));
        return Collections.unmodifiableMap(map);
    }
}
