package com.nexusiam.sso.federation.service;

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
 * 上游身份源「属性映射」的目标字段词表。
 *
 * <p>名字一律取自 {@link FederationLoginService#MAPPABLE_TARGETS}，也就是
 * {@code FederationLoginService.applyAttributeMapping} 里那个 switch 真正会写的字段；
 * 映射的<b>值</b>是上游 claim 的点路径（例如 {@code profile.phone_number}），由管理员按上游文档自填。
 * 中文名沿用 {@link BaseUserFields}，只有 {@code phone} 需要额外说明 ——
 * 它和 {@code mobile} 是同一个目标的两种拼法。</p>
 *
 * <p>hint 里刻意写清「这个目标在哪一步生效」：六个目标里只有四个会被 JIT 刷新覆盖，
 * {@code username} 与 {@code avatar} 只在首次登录自动建号时写一次，之后上游怎么改都不会同步过来。
 * 管理员看不到这层区别，配完发现头像永远不更新时只会怀疑映射写错了。</p>
 *
 * <p>{@code externalId}/{@code unionId}/{@code emailVerified} 不在词表里，
 * 保存时由 {@code UpstreamIdpService.normalizeMapping} 按各自的原因明确拒绝。</p>
 */
@Component
public class UpstreamAttributeFieldProvider implements IamFieldProvider {

    public static final String USAGE = "upstreamTarget";

    /** {@code phone} 不是 {@code nxi_user} 的列名，只能借用「手机号」的描述再改名字与说明。 */
    private static final Map<String, IamFieldOption> ALIASES = aliases();

    /** 每个目标在哪一步生效、在哪一步不生效，光看名字猜不出来。 */
    private static final Map<String, String> HINT_OVERRIDES = hintOverrides();

    @Override
    public String usage() {
        return USAGE;
    }

    @Override
    public List<IamFieldOption> options(Long tenantId) {
        // 这份词表与租户无关：applyAttributeMapping 的 switch 没有扩展属性分支，
        // tenantId 只是 SPI 签名要求的入参，留着以便将来支持 attributes.<键> 时不必改调用方
        List<IamFieldOption> options = new ArrayList<>();
        for (String target : FederationLoginService.MAPPABLE_TARGETS) {
            options.add(describe(target));
        }
        return options;
    }

    private IamFieldOption describe(String target) {
        IamFieldOption option = ALIASES.containsKey(target) ? ALIASES.get(target) : BaseUserFields.find(target);
        if (option == null) {
            // 走到这里说明 applyAttributeMapping 新认了一个既不是 nxi_user 列、也没在这里登记的目标。
            // 下拉框报错优于缺项：缺项会使保存期校验连带拒绝这个新目标，
            // 表现为「下拉框里没有、手填也存不进去」。
            throw new IllegalStateException("上游属性映射目标缺少字段描述: " + target);
        }
        String hint = HINT_OVERRIDES.get(target);
        return hint == null ? option : option.withHint(hint);
    }

    private static Map<String, IamFieldOption> aliases() {
        Map<String, IamFieldOption> map = new LinkedHashMap<>();
        IamFieldOption mobile = BaseUserFields.find("mobile");
        if (mobile == null) {
            throw new IllegalStateException("上游属性映射别名借用的基础字段不存在: mobile");
        }
        map.put("phone", IamFieldOption.of("phone", mobile.label(), mobile.group(), mobile.type(),
                "与 mobile 完全等价，两个拼法都认，落点都是同一个手机号字段；"
                        + "上游 claim 里叫 phone / phone_number 时用它更直观，不含国家码"));
        return Collections.unmodifiableMap(map);
    }

    private static Map<String, String> hintOverrides() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("username", "仅用于首次登录自动建号：作为登录名基础，冲突时追加后缀重试（最多 5 次）；"
                + "建号后后续登录不再修改登录名");
        map.put("email", "自动建号时写入邮箱；此后每次登录的 JIT 刷新只在上游声明该邮箱已验证时才覆盖本地邮箱。"
                + "还要注意：映射一旦改写了邮箱，本次登录的「邮箱已验证」标记会被降为 false"
                + "（适配器验证的是它自己取到的那个邮箱，不是映射换上的这个），"
                + "于是映射来的邮箱不会被刷进已关联的账号");
        map.put("mobile", "写入 nxi_user.mobile：建号时写，之后每次登录的 JIT 刷新也会覆盖；不含国家码");
        map.put("displayName", "同时写进昵称与显示名两列（建号与 JIT 刷新都是）；"
                + "上游没有单独的昵称字段可映射，两者只能一起变");
        map.put("avatar", "只在首次登录自动建号时写入；JIT 刷新的字段清单里没有头像，"
                + "所以上游换了头像不会同步过来，要更新得在 IAM 侧改");
        return Collections.unmodifiableMap(map);
    }
}
