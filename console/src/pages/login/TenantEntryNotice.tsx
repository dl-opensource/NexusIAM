import { Alert } from 'antd';
import { useTenantResolution } from '@/hooks/useTenantResolution';
import { isTenantUnresolved } from '@/utils/tenant';

/** 地址栏里的编码是外部输入，长度不受控；截断口径与后端过滤器写日志时一致。 */
const MAX_CODE_LENGTH = 64;

/**
 * 门户的「租户入口无效」常驻告警。
 *
 * <p>放在这里而不是 {@code LoginShell} 中，是因为 {@code LoginShell} 刻意不读取任何 React 上下文：
 * 控制台的「品牌配置」与「登录页配置」两处实时预览也渲染它，那两层没有 I18nProvider / ThemeProvider，
 * 不应在预览中出现只有真实门户才可能产生的租户错误。</p>
 *
 * <p>不接 {@code t()}：进入该分支表示 {@code X-Tenant-Code} 未被解析成功，
 * 品牌、词条、登录页配置三个请求全部 404，取词函数只能返回自身的兜底文案，
 * 传入一个必然回退的 t 没有实际作用。</p>
 *
 * <p>刻意不可关闭：它是该屏「外观为何不符、为何无法登录」的唯一解释，
 * 关闭后剩下的是品牌与配置全为默认值的门户，与真正的默认租户入口无法区分。</p>
 */
export function TenantEntryNotice() {
  const resolution = useTenantResolution();
  if (!isTenantUnresolved(resolution)) {
    return null;
  }
  const requested = (resolution.requested ?? '').slice(0, MAX_CODE_LENGTH);
  return (
    <Alert
      type="error"
      showIcon
      style={{ marginBottom: 16 }}
      title="租户入口无效"
      description={`地址里的租户编码「${requested}」没有被服务端认出来，现在展示的是默认入口的品牌与配置，登录也不会落到那个租户。请核对编码是否拼错；如果租户是刚创建的，请等待约一分钟后再刷新。`}
    />
  );
}
