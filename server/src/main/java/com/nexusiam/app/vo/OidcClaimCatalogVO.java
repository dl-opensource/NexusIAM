package com.nexusiam.app.vo;

import com.nexusiam.app.oidc.OidcClaimCatalog.OidcClaimOption;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Data;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Data
@Schema(description = "OIDC 令牌声明目录：默认发送的声明与可按应用追加的声明")
public class OidcClaimCatalogVO {

    @Schema(description = "默认发送、不能按应用取消的声明；控制台按只读渲染。"
            + "其中六个受 scope 约束，条件写在各自的 scope 字段上，为空才是无条件发送")
    private List<Claim> defaultClaims;

    @Schema(description = "可追加的声明，按分组排列")
    private List<ClaimGroup> selectable;

    @Data
    @Schema(description = "一条令牌声明")
    public static class Claim {

        @Schema(description = "JWT 里的声明名，配置应用时提交的就是它", example = "real_name")
        private String claim;

        @Schema(description = "中文显示名", example = "真实姓名")
        private String label;

        @Schema(description = "值的来源，让管理员看清自己正在放行什么", example = "nxi_user.real_name")
        private String source;

        @Schema(description = "必须授予该 scope 才下发；为空表示不受 scope 约束", example = "profile")
        private String scope;

        @Schema(description = "是否 OIDC Core 定义的标准声明")
        private boolean standard;

        @Schema(description = "只能配在这一种令牌上（id_token / access_token）；为空表示两种都可配",
                example = "access_token")
        private String tokenType;
    }

    @Data
    @Schema(description = "一组可追加的声明")
    public static class ClaimGroup {

        @Schema(description = "分组名", example = "IAM 自有声明")
        private String group;

        private List<Claim> claims;
    }

    /**
     * 把词表摊平成控制台要的形状：可选声明按 {@code group} 归节，
     * 分组顺序沿用词表本身的顺序（标准声明、IAM 自有声明、自定义属性），
     * 不重新排序，否则界面上的分节顺序会随词表增删而变。
     */
    public static OidcClaimCatalogVO of(List<OidcClaimOption> defaults, List<OidcClaimOption> selectable) {
        OidcClaimCatalogVO vo = new OidcClaimCatalogVO();
        vo.setDefaultClaims(defaults.stream().map(OidcClaimCatalogVO::claim).toList());
        Map<String, List<Claim>> grouped = new LinkedHashMap<>();
        for (OidcClaimOption option : selectable) {
            grouped.computeIfAbsent(option.group(), key -> new ArrayList<>()).add(claim(option));
        }
        List<ClaimGroup> groups = new ArrayList<>(grouped.size());
        grouped.forEach((name, claims) -> {
            ClaimGroup group = new ClaimGroup();
            group.setGroup(name);
            group.setClaims(claims);
            groups.add(group);
        });
        vo.setSelectable(groups);
        return vo;
    }

    private static Claim claim(OidcClaimOption option) {
        Claim claim = new Claim();
        claim.setClaim(option.claim());
        claim.setLabel(option.label());
        claim.setSource(option.source());
        claim.setScope(option.scope());
        claim.setStandard(option.standard());
        claim.setTokenType(option.tokenType());
        return claim;
    }
}
