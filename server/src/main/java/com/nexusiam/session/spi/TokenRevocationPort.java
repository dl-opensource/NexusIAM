package com.nexusiam.session.spi;

/**
 * 令牌吊销端口：会话被处置时，一并吊销该用户名下的 OIDC 令牌。
 *
 * <p>做成端口而不是让 {@code SessionService} 直接调令牌模块：{@code session} 包<b>不依赖 {@code auth}</b>
 * （只依赖 common / session / audit / crypto / identity / config），引入 {@code auth.oidc} 的服务会新开
 * 一条模块依赖方向。SPI 端口 + {@code ObjectProvider} 把实现留在 {@code auth.oidc}，与
 * {@code auth.spi.MachineCredentialValidator} 由 {@code nhi} 实现同一范式。
 *
 * <p>必要性：{@code SessionService.revokeInternal} 只发 SLO 通知、不修改 {@code oauth2_authorization}，
 * 因此仅吊销会话时应用持有的 access/refresh token 不受影响，仍可无限续期。处置语义上的「终止会话」
 * 必须终止该用户的全部访问，而不只是 IAM 自身的登录态。</p>
 */
public interface TokenRevocationPort {

    /** 会话处置联动时写进台账的吊销来源。 */
    String SOURCE_SESSION_LINKED = "SESSION_LINKED";

    /** 账号停用/离职联动时写进台账的吊销来源。 */
    String SOURCE_USER_DISABLED = "USER_DISABLED";

    /**
     * 吊销该用户名下所有仍然有效的 OIDC 令牌。
     *
     * <p>实现必须<b>自行捕获全部异常</b>：会话已经终止，这是既成事实，
     * 不得因令牌侧出错而回滚或上抛会话吊销。未能吊销的令牌留在台账上，
     * 等下一次处置或管理员手工吊销。</p>
     *
     * @param tenantId      租户
     * @param userId        用户主键。<b>不能传登录名</b>——登录名可改可复用，
     *                      改名后即静默失配，主键才是不变标识
     * @param revokeSource  取值见 {@code OidcRevokeSource}
     * @param reason        写进台账与审计明细的理由
     * @param actor         操作人；系统联动时为 null
     * @return 实际吊销的授权条数
     */
    int revokeAllOfUser(Long tenantId, Long userId, String revokeSource, String reason, String actor);
}
