import { useState } from 'react';
import { Alert, Button } from 'antd';
import { useSession } from '@/store/session';

/**
 * 「正在以其他租户身份操作」的常驻强提示。
 *
 * <p>它必须始终显示且不可关闭：切换状态只存在于 sessionStorage 与每个请求的请求头中，
 * 界面其余部分（侧边栏、按钮、配色）与平时完全一致。关闭该横幅后，
 * 界面上没有任何信息表明后续删除操作作用于其他租户。刷新页面时它由
 * {@code /me} 回传的 {@code actingTenantId} 重建，因此不会因刷新而消失。</p>
 *
 * <p>退出切换同样整页重载，理由与进入时相同：当前页面的组件状态中全部是目标租户的数据。</p>
 */
export function ActingTenantBanner() {
  const { actingTenant, exitActAs } = useSession();
  const [busy, setBusy] = useState(false);

  if (!actingTenant) {
    return null;
  }

  const label = actingTenant.tenantName
    ? `${actingTenant.tenantName}（${actingTenant.tenantCode}）`
    : actingTenant.tenantCode;

  const exit = async () => {
    setBusy(true);
    try {
      await exitActAs();
      window.location.reload();
    } catch {
      // exitActAs 内部已处理刷新失败；确实出错时横幅仍在，状态不会被静默清除
    } finally {
      setBusy(false);
    }
  };

  return (
    <Alert
      type="warning"
      showIcon
      banner
      closable={false}
      title={`正在以租户「${label}」的身份操作`}
      description="此后数据读写与审计记录都落在该租户；「我的 XX」（我发出的委派、我的账号关联、我的审查待办、我的临时权限工单、我的站内信、我的设备与会话）仍按你所属的租户读取。账号、会话与登录状态仍属于原租户，登出与 OIDC 协议端点不受影响。切换只在本标签页生效，关闭标签页或退出登录即恢复。"
      action={
        <Button size="small" loading={busy} onClick={() => void exit()}>
          退出切换
        </Button>
      }
    />
  );
}
