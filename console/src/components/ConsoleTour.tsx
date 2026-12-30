import { useMemo } from 'react';
import { Tour, type TourProps } from 'antd';
import { usePreferences } from '@/store/preferences';
import { formatKeys } from '@/hooks/useConsoleShortcuts';

interface TourStop {
  key: string;
  title: string;
  description: string;
  placement: TourProps['placement'];
}

/**
 * 五站导览，站点顺序按新用户最易受阻的位置排列，而不是按顶栏从左到右。
 *
 * <p>只指向外壳，不指向任何业务页面：外壳在六十条路由下是同一套 DOM，导览不会因
 * 当前所在页面而指向不存在的元素。业务页面各自的说明写在 PageContainer 的 description 中。</p>
 */
const STOPS: TourStop[] = [
  {
    key: 'nav',
    title: '导航按域分组',
    description: `六十个页面分成身份、认证、授权、安全、治理等十二个域。侧栏可收起为图标条（快捷键 ${formatKeys('[')}），收起后鼠标悬停仍会展开，无需为查找页面反复开合。`,
    placement: 'bottom',
  },
  {
    key: 'search',
    title: '先搜索再选择',
    description: `${formatKeys('mod+k')} 打开命令面板：输入页名直达，也可执行刷新本页、切换明暗、折叠侧栏等命令。`,
    placement: 'bottom',
  },
  {
    key: 'tenant',
    title: '先确认当前租户',
    description: '平台管理员可以跨租户操作，而所有配置只作用于当前租户。修改身份源、登录页或策略前须先确认此处，在错误的租户中修改配置难以被发现。',
    placement: 'bottomRight',
  },
  {
    key: 'prefs',
    title: '调整界面偏好',
    description: '五种布局形状、侧栏宽度、信息密度、面包屑、标签页、操作者水印均在此处配置。改动立即生效并记录在本机，更换浏览器后不会同步。',
    placement: 'bottomRight',
  },
  {
    key: 'account',
    title: '账号与退出',
    description: '在个人设置中修改口令、绑定 MFA、查看并终止自己的会话。怀疑账号被他人使用时，先在该处查看「我的会话」，比直接修改口令更能确认实际情况。',
    placement: 'bottomRight',
  },
];

function targetOf(key: string): HTMLElement | null {
  return document.querySelector<HTMLElement>(`[data-tour="${key}"]`);
}

/**
 * 界面导览。
 *
 * <p>刻意不自动弹出：控制台是每天要用的工具，不是第一次访问的落地页，
 * 开局盖一层遮罩会挡住管理员本来要做的事。邀请放在概览页，随时可从命令面板重看。</p>
 *
 * <p>站点在打开这一刻按「目标是否真的在 DOM 里」过滤。窄屏顶栏会收掉搜索与租户名，
 * 小部件也能被逐个关掉；不过滤的话那几步会指向 null，导览就变成对着空气讲解。</p>
 */
export function ConsoleTour() {
  const { tourOpen, closeTour } = usePreferences();

  const steps = useMemo<TourProps['steps']>(() => {
    if (!tourOpen) {
      return [];
    }
    return STOPS.filter((stop) => targetOf(stop.key) !== null).map((stop) => ({
      title: stop.title,
      description: stop.description,
      placement: stop.placement,
      target: () => targetOf(stop.key) as HTMLElement,
    }));
  }, [tourOpen]);

  return (
    <Tour
      open={tourOpen && (steps?.length ?? 0) > 0}
      steps={steps}
      onClose={closeTour}
      onFinish={closeTour}
      gap={{ offset: 6, radius: 4 }}
      scrollIntoViewOptions={{ block: 'center' }}
      rootClassName="nx-tour"
    />
  );
}