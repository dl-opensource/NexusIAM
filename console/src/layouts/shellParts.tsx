import { useLayoutEffect, useMemo, useRef, type ReactNode } from 'react';
import { Breadcrumb, Button, Dropdown, Space, Tooltip, Typography } from 'antd';
import {
  BulbFilled,
  BulbOutlined,
  FullscreenExitOutlined,
  FullscreenOutlined,
  GlobalOutlined,
  QuestionCircleOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  SearchOutlined,
  SettingOutlined,
} from '@ant-design/icons';
import type { ConsoleTab } from '@/store/tabs';
import type { LayoutShape, WidgetPrefs } from '@/store/preferences';
import type { ThemeMode } from '@/theme/tokens';
import { formatKeys } from '@/hooks/useConsoleShortcuts';

/**
 * 控制台外壳的展示件。
 *
 * <p>单独成文件是为了让 ConsoleLayout 只剩「按偏好拼结构」这一件事：这五种布局复用同一批
 * 零件（品牌块、小部件排、面包屑、标签栏），差别只在把它们各放在哪个位置。</p>
 */

export interface BrandMarkProps {
  logoLight?: string;
  logoDark?: string;
  name: string;
  /** 侧栏里的品牌块要自己占一行，顶栏里则与工具同排 */
  variant: 'header' | 'sider';
  /** 折叠到 56px 时只剩一个 Logo 盒，平台名先让位 */
  compact?: boolean;
}

/**
 * Logo + 平台名。
 *
 * <p>亮/暗两份 Logo 都渲染，由 CSS 按 data-theme 选一份：只取 logoLightUrl 会让租户配的
 * 「暗色背景用」Logo 永远用不上，暗色顶栏下浅色标识也读不清。
 * 尺寸同时限制宽高，否则横长条 Logo 会把平台名顶到屏幕外。</p>
 *
 * <p>亮暗类名只在两份都配了时才加，否则只配了亮色 Logo 的租户一切暗色，
 * [data-theme=dark] .nx-logo-light 会把它 display:none 掉而暗色那张又不存在，
 * 顶栏就只剩一个平台名。与 LoginShell 同一口径。</p>
 */
export function BrandMark({ logoLight, logoDark, name, variant, compact }: BrandMarkProps) {
  const logo = logoLight || logoDark ? (
    <div className="nx-logo-box nx-logo-box--console">
      {logoLight ? (
        <img className={logoDark ? 'nx-logo nx-logo-light' : 'nx-logo'} src={logoLight} alt="" />
      ) : null}
      {logoDark ? (
        <img className={logoLight ? 'nx-logo nx-logo-dark' : 'nx-logo'} src={logoDark} alt="" />
      ) : null}
    </div>
  ) : null;

  if (variant === 'sider') {
    return (
      <div className="nx-brand-sider">
        {logo ?? <span className="nx-brand-fallback">NX</span>}
        {!compact ? <span className="nx-brand-sider-name">{name}</span> : null}
      </div>
    );
  }
  return (
    <div className="nx-brand-header">
      {logo ?? <SafetyCertificateOutlined style={{ fontSize: 18 }} />}
      <Typography.Text strong ellipsis style={{ fontSize: 15 }}>
        {name}
      </Typography.Text>
    </div>
  );
}

export interface HeaderWidgetsProps {
  widgets: WidgetPrefs;
  mobile: boolean;
  mode: ThemeMode;
  brandMode: ThemeMode;
  userPicked: boolean;
  /** 明暗三档里选了哪一档就直写哪一档，不在组件里做「已是当前档就当没点」的推断 */
  onPickMode: (mode: ThemeMode) => void;
  onFollowBrand: () => void;
  locale: string;
  locales: string[];
  onLocale: (locale: string) => void;
  /** 词条覆盖范围说明，直接显示在下拉里 */
  localeHint: string;
  fullscreenSupported: boolean;
  fullscreen: boolean;
  onFullscreen: () => void;
  onSearch: () => void;
  onRefresh: () => void;
  onShortcuts: () => void;
  onPreferences: () => void;
  /** 当前生效的预设名，给锁定说明用 */
  presetName: string;
  /**
   * 明暗档是否由租户选的内置预设写死。
   *
   * <p>14 套内置预设各自带算法与硬写的组件级底色，选了其中一套，明暗档就不再跟随用户选择。
   * 这时三档全部禁用并给出原因：观感由租户品牌配置决定，操作员本机无法修改。</p>
   */
  modeLocked: boolean;
}

/**
 * 顶栏右侧的小部件排：搜索、刷新、全屏、语言、明暗、快捷键，最后紧跟偏好设置入口。
 *
 * <p>每一项都能单独关掉（偏好设置除外）：关闭后就没有第二个入口，因此该项恒定渲染。
 * 窄屏下只留图标、不带文字，宽度优先让给面包屑与标签。</p>
 */
export function HeaderWidgets(props: HeaderWidgetsProps) {
  const {
    widgets, mobile, mode, brandMode, userPicked, onPickMode, onFollowBrand,
    locale, locales, onLocale, localeHint, fullscreenSupported, fullscreen, onFullscreen,
    onSearch, onRefresh, onShortcuts, onPreferences, presetName, modeLocked,
  } = props;

  return (
    /*
     * 每个图标按钮都显式给 aria-label：@ant-design/icons 渲染的是
     * role="img" aria-label={icon.name}（AntdIcon.js:48），仅含图标的按钮被读屏读出的是
     * 「reload」「setting」这类英文图标名。Tooltip 的中文标题只是悬浮提示，不是可及名称；
     * HTML title 也只在按钮完全没有内容时才兜底，而这里存在图标内容，无法兜底。
     */
    <Space size={2}>
      {widgets.search ? (
        <Tooltip title={`搜索页面与命令（${formatKeys('mod+k')}）`}>
          <Button type="text" size="small" icon={<SearchOutlined />} onClick={onSearch} aria-label="搜索页面与命令" data-tour="search">
            {mobile ? null : <span style={{ fontSize: 12 }}>搜索</span>}
          </Button>
        </Tooltip>
      ) : null}

      {widgets.refresh ? (
        <Tooltip title="重新挂载当前页面（会丢失页内未保存的状态）">
          <Button type="text" size="small" icon={<ReloadOutlined />} onClick={onRefresh} aria-label="刷新当前页面" />
        </Tooltip>
      ) : null}

      {widgets.fullscreen && fullscreenSupported ? (
        <Tooltip title={fullscreen ? '退出全屏' : '浏览器全屏'}>
          <Button
            type="text"
            size="small"
            icon={fullscreen ? <FullscreenExitOutlined /> : <FullscreenOutlined />}
            onClick={onFullscreen}
            aria-label={fullscreen ? '退出全屏' : '浏览器全屏'}
          />
        </Tooltip>
      ) : null}

      {/* 租户只开一种语言时不渲染这颗按钮 */}
      {widgets.language && locales.length > 1 ? (
        <Dropdown
          trigger={['click']}
          menu={{
            selectable: true,
            selectedKeys: [locale],
            items: [
              ...locales.map((item) => ({ key: item, label: item })),
              { type: 'divider' as const },
              // 覆盖范围直接写在下拉里：词条只翻导航，页面正文仍是内置中文，需先声明
              { key: 'hint', label: localeHint, disabled: true },
            ],
            onClick: ({ key }) => {
              if (key !== 'hint') {
                onLocale(key);
              }
            },
          }}
        >
          <Button type="text" size="small" icon={<GlobalOutlined />} title="界面语言" aria-label="界面语言" />
        </Dropdown>
      ) : null}

      {/*
       * 三档而不是两档：只有「亮 ⇄ 暗」一个开关时，用户点击过一次即被永久固定在其选择的档位，
       * 租户此后把配色方案改成 DARK 也不会对该用户生效，且无法得知原因。
       */}
      {widgets.theme ? (
        <Dropdown
          trigger={['click']}
          menu={{
            selectable: true,
            selectedKeys: [userPicked ? mode : 'follow'],
            items: [
              { key: 'light', icon: <BulbOutlined />, label: '亮色', disabled: modeLocked, onClick: () => onPickMode('light') },
              { key: 'dark', icon: <BulbFilled />, label: '暗色', disabled: modeLocked, onClick: () => onPickMode('dark') },
              { type: 'divider' },
              {
                key: 'follow',
                label: `跟随品牌配色（当前${brandMode === 'dark' ? '暗色' : '亮色'}）`,
                disabled: modeLocked || !userPicked,
                onClick: onFollowBrand,
              },
              ...(modeLocked
                ? [
                  { type: 'divider' as const },
                  {
                    key: 'preset-lock',
                    label: `预设「${presetName}」自带${mode === 'dark' ? '暗' : '亮'}色算法，明暗由租户品牌配置锁定；要自行切换请在品牌配置里改用「简约黑白」`,
                    disabled: true,
                  },
                ]
                : []),
            ],
          }}
        >
          <Button
            type="text"
            size="small"
            icon={mode === 'dark' ? <BulbFilled /> : <BulbOutlined />}
            title="界面明暗"
            aria-label="界面明暗"
          />
        </Dropdown>
      ) : null}

      {/* 快捷键帮助只在桌面出现：它的价值是给键盘用户看的，手机上没有键盘 */}
      {widgets.shortcuts && !mobile ? (
        <Tooltip title={`键盘快捷键（${formatKeys('?')}）`}>
          <Button type="text" size="small" icon={<QuestionCircleOutlined />} onClick={onShortcuts} aria-label="键盘快捷键" />
        </Tooltip>
      ) : null}

      <Tooltip title={`界面偏好设置（${formatKeys('mod+,')}）`}>
        <Button type="text" size="small" icon={<SettingOutlined />} onClick={onPreferences} aria-label="界面偏好设置" data-tour="prefs" />
      </Tooltip>
    </Space>
  );
}

export interface BreadcrumbBarProps {
  items: { label: string; icon?: ReactNode; path?: string }[];
  onNavigate: (path: string) => void;
}

/** 面包屑：首页（可选）→ 分组 → 页面。只有带 path 的层级可点。 */
export function BreadcrumbBar({ items, onNavigate }: BreadcrumbBarProps) {
  const computed = useMemo(
    () =>
      items.map((item, index) => ({
        title:
          index === items.length - 1 || !item.path ? (
            <span className="nx-crumb">{item.icon ? <span className="nx-crumb-icon">{item.icon}</span> : null}{item.label}</span>
          ) : (
            // 真 button 而不是挂 tabIndex 的 span：回车/空格、焦点环、读屏播报都由浏览器负责
            <button type="button" className="nx-crumb nx-crumb--link" onClick={() => onNavigate(item.path as string)}>
              {item.icon ? <span className="nx-crumb-icon">{item.icon}</span> : null}
              {item.label}
            </button>
          ),
      })),
    [items, onNavigate],
  );
  return (
    <div className="nx-crumb-bar">
      <Breadcrumb items={computed} />
    </div>
  );
}

export interface TabBarProps {
  tabs: ConsoleTab[];
  active: string;
  icons: Record<string, ReactNode>;
  showIcon: boolean;
  onSelect: (path: string) => void;
  onClose: (path: string) => void;
  onCloseOthers: (path: string) => void;
  onCloseAll: () => void;
  onRefresh: () => void;
}

/**
 * 标签页栏。
 *
 * <p>手写而不是用 antd Tabs：Tabs 的下划线与药丸底色已经被品牌色规则占住（见 theme/tokens.ts
 * 的 Tabs token），再把它当导航栏用会出现「同一页两套页签语义」。这里的类名与那条规则无关。</p>
 *
 * <p><b>没有 keep-alive</b>：点击标签即重新挂载、重新取数，页内未保存的表单状态会丢失。</p>
 */
export function TabBar({
  tabs, active, icons, showIcon, onSelect, onClose, onCloseOthers, onCloseAll, onRefresh,
}: TabBarProps) {
  const scrollRef = useRef<HTMLDivElement>(null);

  /*
   * 该栏横向滚动，标签上限 30 张，从侧栏进入层级较深的页面时其 chip 往往在视口之外，
   * 标签栏上无法看出当前所在页面。这里将 active 标签滚动进可视区。
   *
   * 不用 scrollIntoView：它会连带滚动所有可滚动祖先，使整页一起偏移。
   * 只修改本容器的 scrollLeft，且仅在确实被遮挡时修改，已完整可见则不修改。
   * useLayoutEffect 而非 useEffect：后者在绘制后才执行，会出现 chip 跳动。
   *
   * 依赖中的 tabs 必须是稳定引用（store/tabs 与 ConsoleLayout 的 translatedTabs 均已保证），
   * 否则每次无关重渲染都会执行一次，把用户手动滚动到其他标签的位置重置回来。
   */
  useLayoutEffect(() => {
    const box = scrollRef.current;
    const index = tabs.findIndex((tab) => tab.path === active);
    if (!box || index < 0) {
      return;
    }
    const chip = box.children[index] as HTMLElement | undefined;
    if (!chip) {
      return;
    }
    const boxRect = box.getBoundingClientRect();
    const chipRect = chip.getBoundingClientRect();
    if (chipRect.left < boxRect.left) {
      box.scrollLeft -= boxRect.left - chipRect.left + 8;
    } else if (chipRect.right > boxRect.right) {
      box.scrollLeft += chipRect.right - boxRect.right + 8;
    }
  }, [active, tabs]);

  return (
    <div className="nx-tabbar">
      <div className="nx-tabbar-scroll" ref={scrollRef}>
        {tabs.map((tab) => (
          <div
            key={tab.path}
            className={`nx-tab${tab.path === active ? ' nx-tab--active' : ''}`}
            onClick={() => onSelect(tab.path)}
            onAuxClick={(event) => {
              // 中键关闭是桌面浏览器里最接近「关掉这张标签」的既有习惯
              if (event.button === 1) {
                event.preventDefault();
                onClose(tab.path);
              }
            }}
            title={tab.path}
          >
            {/*
              切换标签的可聚焦控件是这枚 button，不是外层 chip。chip 自己挂 role="button"
              加 tabIndex={-1} 时键盘进不来，而 role=button 的子内容按 ARIA 是装饰性的，
              里面那枚关闭按钮在读屏里也会一并消失。
              button 不写 onClick —— 回车产生的 click 冒泡到 chip 上那一个，与鼠标点 chip
              空白处走同一条路径，不会把同一张标签选两遍。
            */}
            <button
              type="button"
              className="nx-tab-open"
              aria-current={tab.path === active ? 'page' : undefined}
            >
              {showIcon && icons[tab.path] ? <span className="nx-tab-icon">{icons[tab.path]}</span> : null}
              <span className="nx-tab-title">{tab.title}</span>
            </button>
            <button
              type="button"
              className="nx-tab-close"
              aria-label={`关闭 ${tab.title}`}
              onClick={(event) => {
                event.stopPropagation();
                onClose(tab.path);
              }}
            >
              ×
            </button>
          </div>
        ))}
      </div>
      <Dropdown
        trigger={['click']}
        menu={{
          items: [
            { key: 'refresh', label: '刷新当前标签', onClick: onRefresh },
            { key: 'others', label: '关闭其他标签', disabled: tabs.length < 2, onClick: () => onCloseOthers(active) },
            { key: 'all', label: '关闭全部标签', onClick: onCloseAll },
          ],
        }}
      >
        <Button type="text" size="small" className="nx-tabbar-more">⌄</Button>
      </Dropdown>
    </div>
  );
}

/**
 * 偏好面板里的布局示意图：两个灰块表示品牌/导航块与内容区的相对位置。
 *
 * <p>给图而不是只给名字，是因为「混合双列」这类名字无法从字面推出结构，而运营选错一档
 * 只能靠重新打开这个面板改回来。</p>
 */
export function LayoutPreview({ shape }: { shape: LayoutShape }) {
  const cells: ReactNode[] = [];
  if (shape.headerRows === 2) {
    cells.push(<span key="r1" className="nx-preview-line" />);
    cells.push(<span key="r2" className="nx-preview-line nx-preview-line--short" />);
  } else {
    cells.push(<span key="r1" className="nx-preview-line" />);
  }
  const body = (
    <span className="nx-preview-body">
      {shape.brand === 'sider' ? <span className="nx-preview-brand" /> : null}
      {shape.groups === 'rail' ? <span className="nx-preview-rail" /> : null}
      {shape.groups !== 'header' ? <span className="nx-preview-nav" /> : null}
      <span className="nx-preview-main" />
    </span>
  );
  return (
    <span className={`nx-preview${shape.headerRows === 2 ? ' nx-preview--tall' : ''}`}>
      {cells}
      {body}
    </span>
  );
}
