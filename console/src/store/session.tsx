import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { authApi, type CurrentUser } from '@/api/auth';
import { ApiError, post } from '@/api/client';
import { clearActAs, getActAs, setActAs, type ActAsTenant } from '@/utils/actAs';
import { matchesPermission } from '@/utils/permission';

interface SessionValue {
  user: CurrentUser | null;
  loading: boolean;
  setUser: (user: CurrentUser | null) => void;
  refresh: () => Promise<CurrentUser | null>;
  /** 自助登出，原因恒为 USER（后端不接受客户端指定，见 authApi.logout） */
  signOut: () => Promise<void>;
  hasPermission: (code: string) => boolean;
  hasAnyPermission: (codes: string[]) => boolean;
  hasRole: (code: string) => boolean;
  isPlatformAdmin: boolean;
  /**
   * 平台管理员当前正在以哪个租户的身份操作；未切换时为 null。
   * 以 {@code /me} 回传的字段为准（而不是直接读 sessionStorage）：刷新后横幅必须还在，
   * 而点击事件里写进存储的状态活不过一次刷新。
   */
  actingTenant: ActAsTenant | null;
  /** 切到目标租户；后端拒绝（非平台管理员、租户不存在或非 ACTIVE）时抛出 */
  switchTenant: (tenant: { id: number; code: string; name?: string }) => Promise<void>;
  /** 退回自己所属租户 */
  exitActAs: () => Promise<void>;
}

const SessionContext = createContext<SessionValue | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const current = await authApi.me();
      // 本地还留着切换状态、服务端却没有回传：说明这个头没被接受（租户被挂起、平台管理员身份被移除……）。
      // 以后端为准清掉 —— 否则横幅说「正在以 B 操作」而请求实际写入自身租户，
      // 这是整个功能里最难被发现的一种不一致
      if (!current?.actingTenantId && getActAs()) {
        clearActAs();
      }
      setUser(current);
      return current;
    } catch (error) {
      /*
       * 切换目标在上次使用后被挂起/归档时 /me 会 403。若直接清空会话，用户会被踢回登录页，
       * 而登录后 sessionStorage 里仍是那个不可用的租户 → 再次 403 → 死循环。
       * 先丢掉切换状态重试一次：真正的会话失效（401）第二次仍然失败，行为与从前完全一致。
       */
      if (getActAs() && error instanceof ApiError && error.status === 403) {
        clearActAs();
        try {
          const current = await authApi.me();
          setUser(current);
          return current;
        } catch {
          // 落到下面统一清空
        }
      }
      // 未登录时 /auth/me 返回 401，拦截器已负责跳转，这里只清空本地状态
      setUser(null);
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const signOut = useCallback(async () => {
    try {
      await authApi.logout();
    } catch {
      // 会话可能已经在服务端失效，本地状态仍要清
    }
    // 登出后切换状态失去归属主体：留着它，下一个在这个标签页登录的人
    //（哪怕根本不是平台管理员）会带着一个自己没选过的租户头去读数据
    clearActAs();
    setUser(null);
  }, []);

  /**
   * 切换租户：先让后端校验完（平台管理员、租户存在且 ACTIVE）并落下审计，再写本地状态。
   *
   * <p>顺序反了的话，一次被拒绝的切换会在 sessionStorage 里留下目标租户，
   * 之后的每个请求都带着它、而界面上一点提示都没有。</p>
   *
   * <p><b>目标等于自己所属的租户时直接走退出切换</b>：两者在语义上是同一件事，
   * 而「目标 == 自己」的 acting 状态会让审计多出两个字段、`/me` 回传、控制台显示一条
   * 「正在以自己操作」的横幅。UI 上两个入口都已禁选，这里是所有入口共用的最后一道——
   * 以后新增调用点时不再需要各自记得判断一次。</p>
   */
  const switchTenant = useCallback(
    async (tenant: { id: number; code: string; name?: string }) => {
      if (user?.tenantId === tenant.id) {
        clearActAs();
        await refresh();
        return;
      }
      await post<void>(`/api/v1/tenants/${tenant.id}/act-as`);
      setActAs({ tenantId: tenant.id, tenantCode: tenant.code, tenantName: tenant.name });
      await refresh();
    },
    [refresh, user?.tenantId],
  );

  const exitActAs = useCallback(async () => {
    clearActAs();
    await refresh();
  }, [refresh]);

  /**
   * 名称取自本地存储：{@code /me} 只回传 id 与编码，为取得名称再查一次租户表
   * 会使控制台每次刷新都多一次请求。存储中没有时（例如手工修改了 sessionStorage）只显示编码，
   * 而编码是比名称更不易认错的标识。
   */
  const actingTenant = useMemo<ActAsTenant | null>(() => {
    if (!user?.actingTenantId) {
      return null;
    }
    const stored = getActAs();
    return {
      tenantId: user.actingTenantId,
      tenantCode: user.actingTenantCode ?? stored?.tenantCode ?? '',
      tenantName: stored?.tenantName,
    };
  }, [user]);

  const value = useMemo<SessionValue>(() => {
    const permissions = user?.permissionCodes ?? [];
    const roles = new Set(user?.roleCodes ?? []);
    const platformAdmin = user?.platformAdmin === true;
    return {
      user,
      loading,
      setUser,
      refresh,
      signOut,
      isPlatformAdmin: platformAdmin,
      actingTenant,
      switchTenant,
      exitActAs,
      // 平台管理员在 UserPrincipal.hasPermission 里就是无条件放行，前端保持一致
      hasPermission: (code) => platformAdmin || matchesPermission(permissions, code),
      hasAnyPermission: (codes) => platformAdmin || codes.some((code) => matchesPermission(permissions, code)),
      hasRole: (code) => roles.has(code),
    };
  }, [user, loading, refresh, signOut, actingTenant, switchTenant, exitActAs]);

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const context = useContext(SessionContext);
  if (!context) {
    throw new Error('useSession 必须在 SessionProvider 内部使用');
  }
  return context;
}
