package com.nexusiam.sync.mapping;

import com.nexusiam.meta.BaseUserFields;
import com.nexusiam.meta.IamFieldOption;
import com.nexusiam.meta.IamFieldProvider;
import com.nexusiam.sync.service.SourceConfigValidator;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 身份源 {@code config.matchKeys} 的词表。
 *
 * <p>名字取自 {@link SourceConfigValidator#SUPPORTED_MATCH_KEYS}，也就是
 * {@link MatchKeyResolver#resolve} 的 switch 认得的那五个键。写别的名字过去只是被静默跳过
 * （{@code log.debug("忽略未知的匹配键")}），于是「按工号认人」这种配置存下来了、
 * 每轮同步却都走默认优先级，表现为大面积重复建号 —— 保存期校验与这个下拉框一起把这条路堵死。</p>
 */
@Component
public class MatchKeyFieldProvider implements IamFieldProvider {

    public static final String USAGE = "matchKey";

    /**
     * {@code BaseUserFields.find()} 查不到、只能在这里描述的匹配键。
     *
     * <p>{@code uuid} 是 {@code nxi_user} 的列，但被刻意归进 {@code BaseUserFields.exclusions()} ——
     * 它不是可填写的资料，也就不该出现在那十来个共用 {@code BASE} 的下拉框里。代价是这一处必须自行登记，
     * 否则 {@link #describe} 会抛，整个匹配键下拉框直接报错。</p>
     */
    private static final Map<String, IamFieldOption> NON_COLUMN_KEYS = nonColumnKeys();

    /** 每个匹配键的命中判定各不相同，不说明清楚管理员无法排出正确的优先级。 */
    private static final Map<String, String> HINTS = hints();

    @Override
    public String usage() {
        return USAGE;
    }

    @Override
    public List<IamFieldOption> options(Long tenantId) {
        List<IamFieldOption> options = new ArrayList<>();
        for (String key : SourceConfigValidator.SUPPORTED_MATCH_KEYS) {
            options.add(describe(key));
        }
        return options;
    }

    private IamFieldOption describe(String key) {
        IamFieldOption option = NON_COLUMN_KEYS.containsKey(key)
                ? NON_COLUMN_KEYS.get(key)
                : BaseUserFields.find(key);
        if (option == null) {
            throw new IllegalStateException("匹配键缺少字段描述: " + key);
        }
        return option.withHint(HINTS.get(key));
    }

    private static Map<String, IamFieldOption> nonColumnKeys() {
        Map<String, IamFieldOption> map = new LinkedHashMap<>();
        map.put(MatchKeyResolver.KEY_UUID, IamFieldOption.of(MatchKeyResolver.KEY_UUID, "用户 UUID",
                BaseUserFields.GROUP_ACCOUNT, "text", null));
        return Collections.unmodifiableMap(map);
    }

    private static Map<String, String> hints() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put(MatchKeyResolver.KEY_EXTERNAL_ID,
                "按 (身份源, 源侧外部标识) 查 nxi_user_link，与 IAM 里的用户列无关；"
                        + "换身份源或改了源侧 ID 之后旧绑定不会自动迁移，这一档会直接落空");
        map.put(MatchKeyResolver.KEY_UUID,
                "按 nxi_user.uuid 精确匹配。系统生成、全局唯一、不可复用、不随改名变化，"
                        + "是五个匹配键里唯一不会认错人的一档；不在默认优先级里，选了才生效。"
                        + "要让它命中，源侧那一列必须先由本系统写过去（反向推送映射 uuid），"
                        + "或者在入站字段映射里把源侧的 UUID 列映射到 uuid");
        map.put(MatchKeyResolver.KEY_USERNAME,
                "在本租户内按登录名精确匹配；源系统登录名与 IAM 登录名不是同一套命名时不要放在第一档");
        map.put(MatchKeyResolver.KEY_EMAIL,
                "在本租户内按邮箱匹配；邮箱可改可复用，命中到的可能已经不是当初那个人");
        map.put(MatchKeyResolver.KEY_MOBILE,
                "在本租户内按手机号匹配；与 email 同理，号码回收后会把源记录认到别人身上");
        return Collections.unmodifiableMap(map);
    }
}
