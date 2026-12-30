package com.nexusiam.app.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.nexusiam.app.entity.AppEntity;
import com.nexusiam.app.mapper.AppMapper;
import com.nexusiam.app.vo.AppPortalItemVO;
import com.nexusiam.authz.support.AppAccessGuard;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.identity.principal.UserPrincipal;
import com.nexusiam.sso.saml.SamlIdpEndpoints;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 终端用户的「我的应用」门户，消费 {@code nxi_app} 上的 {@code home_url} / {@code category} /
 * {@code sort_no} / {@code visible_in_portal} 四列。
 *
 * <p>复用 {@link AppAccessGuard} 而不另写过滤：「谁可以 SSO 到哪个应用」在六个协议入口上
 * 只有一份判定实现。若仅按 {@code visible_in_portal} 列出，面板上会出现点进去必然被拒的应用。</p>
 *
 * <p>按归属租户而非生效租户过滤，与「我的会话」「我的工单」同一口径：门户是自助视图，
 * 平台管理员切到租户 B 期间仍看自己的应用。管理视角的应用清单走
 * {@code GET /api/v1/apps}（需要 {@code app:read}）。</p>
 *
 * <p>只列启用且勾选门户可见的应用。{@code visible_in_portal} 仅是展示开关，与能否登录无关：
 * 关掉它只是不在面板列出，直接访问协议端点仍按授权模式判定。</p>
 */
@Service
@RequiredArgsConstructor
public class AppPortalService {

    /** IdP 发起：由 IAM 直接签发 SAML 断言推给 SP。 */
    public static final String LAUNCH_IDP_INITIATED = "IDP_INITIATED";
    /** 打开应用主页，由应用自己发起登录（OIDC / CAS / Forward Auth 等）。 */
    public static final String LAUNCH_HOME_URL = "HOME_URL";

    private static final String PROTOCOL_SAML2 = "SAML2";
    private static final Set<String> IDP_CAPABLE_INITIATIONS = Set.of("IDP", "BOTH");

    private final AppMapper appMapper;
    private final AppAccessGuard appAccessGuard;
    private final SamlIdpEndpoints samlIdpEndpoints;

    /**
     * 列出当前登录人有权访问、且管理员勾选了门户可见的启用应用。
     *
     * @param clientIp 客户端 IP，仅传入 POLICY 模式的判定引擎；可以为空
     */
    public List<AppPortalItemVO> mine(String clientIp) {
        UserPrincipal principal = SecurityUtils.requirePrincipal();
        long tenantId = SecurityUtils.homeTenantId();
        List<AppEntity> candidates = appMapper.selectList(new LambdaQueryWrapper<AppEntity>()
                .eq(AppEntity::getTenantId, tenantId)
                .eq(AppEntity::getStatus, AppService.STATUS_ACTIVE)
                .eq(AppEntity::getVisibleInPortal, 1)
                .orderByAsc(AppEntity::getSortNo)
                .orderByDesc(AppEntity::getId));

        List<AppPortalItemVO> items = new ArrayList<>();
        for (AppEntity app : candidates) {
            AppAccessGuard.Verdict verdict = appAccessGuard.check(tenantId, app.getId(), app.getCode(),
                    app.getAuthorizationMode(), principal, clientIp, AppAccessGuard.PEP_PORTAL);
            if (!verdict.allowed()) {
                continue;
            }
            items.add(toItem(app, principal.getTenantCode()));
        }
        return items;
    }

    /**
     * 入口地址。
     *
     * <p>只有 SAML 且 {@code sso_initiation} 允许 IdP 发起时才由 IAM 直接签发断言。
     * <b>OIDC 规范没有 IdP 发起形态</b>：授权码流程必须由 RP 带 {@code redirect_uri} 与
     * {@code state} 起跳，代为猜测跳转地址会违反回调白名单或 CSRF 校验。
     * 其余协议一律打开应用主页，由应用自己发起登录。</p>
     */
    private AppPortalItemVO toItem(AppEntity app, String tenantCode) {
        AppPortalItemVO vo = new AppPortalItemVO();
        vo.setId(app.getId());
        vo.setCode(app.getCode());
        vo.setName(app.getName());
        vo.setDescription(app.getDescription());
        vo.setLogo(app.getLogo());
        vo.setCategory(app.getCategory());
        vo.setProtocol(app.getProtocol());
        vo.setSortNo(app.getSortNo());
        vo.setHomeUrl(app.getHomeUrl());

        String initiation = app.getSsoInitiation() == null ? "" : app.getSsoInitiation().trim().toUpperCase(Locale.ROOT);
        if (PROTOCOL_SAML2.equalsIgnoreCase(app.getProtocol()) && IDP_CAPABLE_INITIATIONS.contains(initiation)) {
            vo.setLaunchKind(LAUNCH_IDP_INITIATED);
            vo.setLaunchUrl(samlIdpEndpoints.ssoInitiateUrl(tenantCode, app.getCode()));
        } else {
            vo.setLaunchKind(LAUNCH_HOME_URL);
            vo.setLaunchUrl(app.getHomeUrl() == null || app.getHomeUrl().isBlank() ? null : app.getHomeUrl().trim());
        }
        return vo;
    }
}