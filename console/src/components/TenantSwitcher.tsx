import { useEffect, useState } from 'react';
import { Select, Tooltip } from 'antd';
import { get, type PageResult } from '@/api/client';
import { useSession } from '@/store/session';

/** GET /api/v1/tenants 的行（com.nexusiam.identity.vo.TenantVO），只取切换器要用的几列。 */
interface TenantOption {
  id: number;
  code: string;
  name?: string;
  displayName?: string;
  status?: string;
}

/**
 * 「回到我自己的租户」这一项的取值。
 *
 * <p>租户 id 从 1 开始，0 在租户表里没有行（它是「平台级数据」的标记，不是一条租户），
 * 所以 0 可以安全地当哨兵值用，不需要再引入一个字符串联合类型去区分。</p>
 */
const HOME = 0;

/**
 * 顶栏租户切换器：仅平台管理员可见。
 *
 * <p>它改的是<b>数据作用域</b>，不是身份。后端 {@code ActAsTenantFilter} 把
 * {@code X-Act-As-Tenant} 写进 {@code TenantContext.actingTenantId}，会话 Cookie 名
 * （{@code {前缀}_T{物理租户id}}）、令牌声明与登出仍然按账号真正的归属租户走 ——
 * 所以切换既不会把人踢下线，也不会把登录状态带进目标租户。</p>
 *
 * <p><b>切换成功后整页重载，而不是只刷新会话：</b>切换之前打开的表格、抽屉、图表都把
 * 旧租户的数据保存在组件状态中，SPA 内部跳转不会使其重新请求。屏幕上保留其他租户的名单，
 * 而后续的删除按钮已指向新租户，这是该功能可造成的最直接的一类误删。
 * 整页加载是唯一能清除该残留数据、同时保留当前位置的方式。</p>
 *
 * <p>租户清单获取失败时只保留「我的租户」一项：切换是辅助能力，不应因一次列表请求失败
 * 而使整个顶栏不可用。关键校验在后端（是平台管理员、租户存在且 ACTIVE），
 * 前端清单只负责正确显示名称。</p>
 */
export function TenantSwitcher() {
  const { user, isPlatformAdmin, actingTenant, switchTenant, exitActAs } = useSession();
  const [options, setOptions] = useState<TenantOption[]>([]);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!isPlatformAdmin) {
      return;
    }
    let alive = true;
    void get<PageResult<TenantOption>>(
      '/api/v1/tenants',
      { pageNum: 1, pageSize: 200 },
      { silent: true },
    )
      .then((page) => {
        if (alive) {
          setOptions(page?.records ?? []);
        }
      })
      .catch(() => {
        // 拦截器已按 silent 处理；清单空着不影响切换回自己的租户
      });
    return () => {
      alive = false;
    };
  }, [isPlatformAdmin]);

  if (!isPlatformAdmin) {
    return null;
  }

  const apply = async (next: number) => {
    if (busy) {
      return;
    }
    const target = options.find((item) => item.id === next);
    setBusy(true);
    try {
      if (!target || target.id === user?.tenantId) {
        // 兜底分支，不是主路径：归属租户项在上面的 options 中已 disabled。
        // 键盘操作、程序化 onChange 或清单获取失败后手工填入 id 时可能进入此分支，
        // 「切回自身租户」必须是退出切换而不是一次目标等于自身的切换。
        // store 层的 switchTenant 与服务端过滤器各自还有一道相同的归一化。
        await exitActAs();
      } else {
        await switchTenant({ id: target.id, code: target.code, name: target.name ?? target.displayName });
      }
      window.location.reload();
    } catch {
      // 后端已经说明原因（租户已挂起、账号不再具备平台管理员权限……），停在当前租户不动
    } finally {
      setBusy(false);
    }
  };

  const homeLabel = user?.tenantName ?? user?.tenantCode ?? '';
  const actingMissing =
    actingTenant !== null && !options.some((item) => item.id === actingTenant.tenantId);

  return (
    <Tooltip title="切换数据作用域：此后所有数据读写都落在目标租户，账号与会话仍属于你自己">
      <Select
        size="small"
        style={{ minWidth: 230 }}
        value={actingTenant?.tenantId ?? HOME}
        loading={busy}
        disabled={busy}
        showSearch
        optionFilterProp="label"
        onChange={(value) => void apply(value as number)}
        options={[
          { value: HOME, label: `我的租户 · ${homeLabel}` },
          // 目标租户在清单返回之后被删掉的情况：把它补出来，否则 Select 会退回显示一个裸 id，
          // 而那正是最容易认错租户的形态。disabled 与文案的「已不可选」必须一致 ——
          // 仅标注「不可选」而实际仍可点击，比不标注更差
          ...(actingMissing && actingTenant
            ? [{
                value: actingTenant.tenantId,
                disabled: true,
                label: `${actingTenant.tenantName ?? actingTenant.tenantCode}（已不可选）`,
              }]
            : []),
          /*
           * 归属租户在清单里再出现一次是纯粹的陷阱：上面已经有一项「我的租户 · X」，
           * 这里再来一个「X（code）」，两者名字几乎一样，而行为并不相同 ——
           * 选上面那个是「退出切换」，选下面这个（在服务端归一化之前）会写进一个
           * 「目标等于自己」的切换态，于是页面显示一条「正在以 X 操作」的横幅，而 X 即本人。
           * 所以直接禁用并标注原因，让「回到自己租户」只有上面那一个入口。
           */
          ...options.map((item) => {
            const isHome = item.id === user?.tenantId;
            const inactive = item.status !== 'ACTIVE';
            return {
              value: item.id,
              disabled: isHome || inactive,
              label: `${item.name ?? item.displayName ?? item.code}（${item.code}）${
                isHome ? ' · 我的租户' : inactive ? ` · ${item.status}` : ''
              }`,
            };
          }),
        ]}
      />
    </Tooltip>
  );
}
