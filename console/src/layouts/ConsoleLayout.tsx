import { Suspense, useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { Outlet, useLocation, useNavigate } from 'react-router-dom';
import { Alert, App as AntdApp, Avatar, ConfigProvider, Drawer, Dropdown, FloatButton, Grid, Layout, Menu, Space, Spin, Typography, Watermark } from 'antd';
import {
  HomeOutlined,
  LogoutOutlined,
  MenuFoldOutlined,
  MenuUnfoldOutlined,
  SettingOutlined,
  UserOutlined,
  VerticalAlignTopOutlined,
} from '@ant-design/icons';
import { ActingTenantBanner } from '@/components/ActingTenantBanner';
import { CommandPalette, rememberVisit, type PaletteCommand } from '@/components/CommandPalette';
import { PreferencesDrawer } from '@/components/PreferencesDrawer';
import { RouteErrorBoundary } from '@/components/RouteErrorBoundary';
import { ConsoleTour } from '@/components/ConsoleTour';
import { ShortcutsModal } from '@/components/ShortcutsModal';
import { TenantSwitcher } from '@/components/TenantSwitcher';
import { formatKeys, useConsoleShortcuts, type ShortcutBinding } from '@/hooks/useConsoleShortcuts';
import { useTenantResolution } from '@/hooks/useTenantResolution';
import { appRoutes } from '@/routes';
import type { AppRoute } from '@/routes/types';
import { useBrand } from '@/store/brand';
import { useI18n } from '@/store/i18n';
import {
  PreferencesProvider,
  headerTotalHeight,
  layoutOption,
  twoRowHeaderOf,
  usePreferences,
} from '@/store/preferences';
import { useSession } from '@/store/session';
import { useConsoleTabs, type ConsoleTab } from '@/store/tabs';
import { useThemeMode } from '@/store/theme';
import { densityComponentSize, densityTheme, type ThemeMode } from '@/theme/tokens';
import { presetLabel } from '@/theme/presets';
import { hasTenantScopeConflict } from '@/utils/tenant';
import {
  activeGroupOf,
  activeLeafOf,
  breadcrumbOf,
  buildGroupItems,
  buildLeafItems,
  buildNavModel,
  buildNestedItems,
  buildRailItems,
  findRouteFor,
  resolveNavLeaf,
} from './menu';
import { BrandMark, BreadcrumbBar, HeaderWidgets, TabBar } from './shellParts';

/** 手动折叠过才记住；断点自动折叠不写这里，否则一次横屏就把用户的偏好覆盖了。 */
const SIDER_COLLAPSED_KEY = 'nexusiam.console.sider';

/** 分组前缀键：窄列与横向菜单都靠它区分「切换上下文」与「跳页面」。 */
const GROUP_PREFIX = 'group:';

/**
 * 标签页与面包屑要多认一条 /profile：它不在路由表里，而是 App.tsx 直接挂在布局路由下的。
 * 漏掉它的话，个人设置这一页既不会出现在标签栏，也不会有标题。
 */
const TAB_ROUTES: AppRoute[] = [...appRoutes, { path: '/profile', title: '个人设置', icon: <UserOutlined />, element: null }];

/**
 * 控制台外壳的入口：只负责把偏好上下文化，剩下的一屏都在 ConsoleChrome 里拼。
 */
export function ConsoleLayout() {
  return (
    <PreferencesProvider>
      <DensityScope>
        <ConsoleChrome />
      </DensityScope>
    </PreferencesProvider>
  );
}

/**
 * 将行距密度实现为一层嵌套 ConfigProvider。
 *
 * <p>单独一层而不是并入 ConsoleChrome 的 JSX：密度需覆盖整棵控制台子树（含抽屉与弹窗，
 * 它们挂在 body 上但仍在 React 树内），包在最外层才能覆盖全部节点。</p>
 *
 * <p>antd 的嵌套 ConfigProvider 会继承父级 theme，因此这里只传留白片段，
 * App.tsx 那层由品牌配色计算的基线无需重述任何 token。</p>
 */
function DensityScope({ children }: { children: ReactNode }) {
  const { prefs } = usePreferences();
  const theme = useMemo(() => densityTheme(prefs.density), [prefs.density]);
  return (
    <ConfigProvider componentSize={densityComponentSize(prefs.density)} theme={theme}>
      {children}
    </ConfigProvider>
  );
}

/**
 * 外壳本体：按偏好把「品牌 / 一级分组 / 页面列表 / 面包屑 / 标签页 / 小部件」拼成当前那一档布局。
 *
 * <p>五种布局不是五套 JSX，而是同一批零件按 {@code LayoutShape} 的三个正交参数摆放：
 * 品牌在顶栏还是侧栏、一级分组在侧栏嵌套还是图标窄列还是顶栏横向、顶栏一排还是两排。
 * 分叉只留这一处，导航数据仍然只从路由表推导一遍（见 layouts/menu.ts）。</p>
 *
 * <p>窄屏（不足 768px）下五种布局都退化为「顶栏 + 抽屉式嵌套菜单」：手机宽度放不下任何一列导航，
 * 而折叠态那 56px 是「看不见也关不掉」的固定税。这一条不受偏好控制，也在偏好面板里写明了。</p>
 */
function ConsoleChrome() {
  const { user, hasPermission, signOut } = useSession();
  const { brand } = useBrand();
  const { mode, setMode, follow, userPicked, brandMode, preset, presetForcesMode } = useThemeMode();
  const { t, locale, locales, setLocale } = useI18n();
  const { prefs, openTour } = usePreferences();
  const { message } = AntdApp.useApp();
  const location = useLocation();
  const navigate = useNavigate();
  const screens = Grid.useBreakpoint();
  /*
   * 首帧 screens 是空对象（antd 要等一次 matchMedia 回调才有值），这里刻意写成 `=== false`
   * 而不是 `!screens.md`：判成手机会让侧栏先以抽屉形态闪一下再弹回常驻，
   * 而窄屏用户多等一帧侧栏是看不见的。
   */
  const mobile = screens.md === false;
  /**
   * 顶栏紧凑档（768–1200px）：侧栏还是常驻的，但顶栏已经放不下「品牌名 + 租户名 + 图标组 + 用户名」。
   * 这一档只收掉两处纯文字冗余，租户名保留在页面副标题，用户名保留在头像菜单。
   */
  const compactHeader = screens.xl === false;
  /**
   * 水印文字：账号 + 租户，两行。刻意不放姓名与手机号 —— 水印自己会出现在每一张截图里，
   * 放个人联系方式等于把它散出去。登录名与租户码足以定位到一次操作。
   */
  const watermarkText = useMemo(
    () => [user?.username ?? '', user?.tenantCode ?? ''].filter(Boolean),
    [user?.username, user?.tenantCode],
  );
  const [collapsed, setCollapsed] = useState<boolean>(readCollapsed);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [preferencesOpen, setPreferencesOpen] = useState(false);
  /** 双列布局里被点开的分组；导航后回到「跟着当前页走」 */
  const [railGroup, setRailGroup] = useState<string | null>(null);
  const [fullscreen, setFullscreen] = useState(false);
  /** 刷新小部件用的挂载序号：换 key 会让内容子树整棵重挂载 */
  const [reloadSeq, setReloadSeq] = useState(0);

  const pathname = location.pathname;
  const shape = layoutOption(prefs.layout).shape;
  const brandInSider = shape.brand === 'sider';
  const groupsInRail = shape.groups === 'rail';
  const groupsInHeader = shape.groups === 'header';
  const twoRowHeader = twoRowHeaderOf(prefs, screens.lg === false);
  const fixed = prefs.fixedHeader;
  const headerTotal = headerTotalHeight(prefs, screens.lg === false);
  const siderCollapsed = !mobile && collapsed;

  /** 词条表命中就用词条，否则用路由表里的内置中文；key 就是中文原文，补一条翻一条 */
  const translate = useCallback((text: string) => t(text, text), [t]);

  const model = useMemo(() => buildNavModel(appRoutes, hasPermission), [hasPermission]);
  const selectedKey = useMemo(() => activeLeafOf(model.leaves, pathname)?.path ?? '/dashboard', [model, pathname]);
  const currentGroup = useMemo(() => activeGroupOf(model, pathname), [model, pathname]);

  /**
   * 标签的标题一律现算自路由表：存下的只有路径，于是「页面在路由表里改了名」会让旧标签
   * 跟着改，而「页面已经下线」会让旧标签在读取阶段就被丢掉。
   *
   * <p>写成 useCallback 而不是普通函数声明：它会进下面那个 effect 的依赖表，每帧新建一个引用
   * 等于每次导航都多跑一次取词。</p>
   */
  const resolveTab = useCallback((path: string): ConsoleTab | null => {
    const route = findRouteFor(TAB_ROUTES, path);
    if (!route) {
      return null;
    }
    return { path, title: resolveNavLeaf(TAB_ROUTES, path).title };
  }, []);

  const { tabs, remember, close, closeOthers, closeAll } = useConsoleTabs({
    persist: prefs.tabs.persist,
    max: prefs.tabs.max,
    resolve: resolveTab,
  });

  const nestedItems = useMemo(() => buildNestedItems(model, translate), [model, translate]);
  const railItems = useMemo(() => buildRailItems(model, translate), [model, translate]);
  const groupItems = useMemo(() => buildGroupItems(model, translate), [model, translate]);

  /** 侧栏/第二列现在列哪一组：双列布局允许先点开分组再挑页面，混合布局只跟着当前页走 */
  const shownGroup = useMemo(
    () => (groupsInRail && railGroup ? model.groups.find((group) => group.title === railGroup) : currentGroup),
    [currentGroup, groupsInRail, model, railGroup],
  );
  const sectionItems = useMemo(() => {
    if (shownGroup) {
      return shownGroup.items;
    }
    const leaf = activeLeafOf(model.topLevel, pathname);
    return leaf ? [leaf] : [];
  }, [model, pathname, shownGroup]);

  const [openKeys, setOpenKeys] = useState<string[]>([]);

  const onMenuClick = useCallback(
    ({ key }: { key: string }) => {
      if (key.startsWith(GROUP_PREFIX)) {
        // 窄列点分组只换上下文：分组本身没有「点开就是一页」的去处
        setRailGroup(key.slice(GROUP_PREFIX.length));
        return;
      }
      navigate(key);
    },
    [navigate],
  );

  const onOpenChange = useCallback(
    (keys: string[]) => {
      if (!prefs.menuAccordion) {
        setOpenKeys(keys);
        return;
      }
      const added = keys.find((key) => !openKeys.includes(key));
      setOpenKeys(added ? [added] : keys.slice(-1));
    },
    [openKeys, prefs.menuAccordion],
  );

  /** 折叠按钮在桌面下收起侧栏、在移动端开合抽屉；仅手动操作的该项偏好会落盘。 */
  const toggleSider = useCallback(() => {
    if (mobile) {
      setDrawerOpen((value) => !value);
      return;
    }
    const next = !collapsed;
    setCollapsed(next);
    writeCollapsed(next);
  }, [collapsed, mobile]);

  const refreshPage = useCallback(() => setReloadSeq((value) => value + 1), []);

  /*
   * 浏览器只在全屏请求来自用户手势时才放行，而且各家策略不同（有的要求元素在文档里可见）。
   * 失败必须给出提示，否则按钮按下后没有任何反馈。
   */
  const fullscreenSupported =
    typeof document !== 'undefined'
    && typeof document.documentElement.requestFullscreen === 'function'
    && document.fullscreenEnabled !== false;

  const toggleFullscreen = useCallback(() => {
    if (document.fullscreenElement) {
      void document.exitFullscreen().then(() => setFullscreen(false));
      return;
    }
    document.documentElement
      .requestFullscreen()
      .then(() => setFullscreen(true))
      .catch(() => message.warning('浏览器拒绝了这次全屏请求，也可以按 F11 进入全屏'));
  }, [message]);

  useEffect(() => {
    const onChange = () => setFullscreen(Boolean(document.fullscreenElement));
    document.addEventListener('fullscreenchange', onChange);
    return () => document.removeEventListener('fullscreenchange', onChange);
  }, []);

  // 命令面板的「最近访问」读取该来源：菜单点击、搜索跳转、直接修改地址栏均计入
  useEffect(() => {
    rememberVisit(pathname);
  }, [pathname]);

  useEffect(() => {
    const tab = resolveTab(pathname);
    if (tab) {
      remember(tab);
    }
  }, [pathname, remember, resolveTab]);

  // 进了新的一页，窄列回到「跟着当前页走」；否则上一组的展开状态会盖住这一页自己的分组
  useEffect(() => {
    setRailGroup(null);
  }, [pathname]);

  // 导航到某个分组下的页面时把该分组展开；手风琴档只留这一个
  useEffect(() => {
    if (!currentGroup) {
      return;
    }
    const key = `${GROUP_PREFIX}${currentGroup.title}`;
    setOpenKeys((current) => {
      if (current.includes(key)) {
        return current;
      }
      return prefs.menuAccordion ? [key] : [...current, key];
    });
  }, [currentGroup, prefs.menuAccordion]);

  // 宽度回到桌面就把抽屉关掉，否则它会带着一个再也关不上的开口留在那儿
  useEffect(() => {
    setDrawerOpen(false);
  }, [mobile]);

  // 移动端选择菜单后关闭抽屉，直接展示内容
  useEffect(() => {
    setDrawerOpen(false);
  }, [pathname]);

  /*
   * 标题归两个各自的使用方写：控制台在 ConsoleLayout，门户在 usePortalPage。
   *
   * 不能放在 BrandProvider 里：它把门户路由也包住了，写死「${platformName} 控制台」
   * 会让终端用户在登录页的标签页上看到「某某公司 控制台」。
   */
  useEffect(() => {
    document.title = brand.platformName ? `${brand.platformName} 控制台` : 'NexusIAM 控制台';
  }, [brand.platformName]);

  const onLogout = useCallback(() => {
    void signOut().then(() => navigate('/login', { replace: true }));
  }, [navigate, signOut]);

  /*
   * 观感由租户品牌配置决定，操作员本机无法修改：选择 14 套内置预设中的任意一套后，
   * 明暗档由该预设的算法固定。因此锁档时三个入口（顶栏下拉、mod+shift+d、命令面板）
   * 一并收起：顶栏下拉保留一条禁用项说明原因并指向品牌配置，快捷键与命令不注册，
   * 避免按下 mod+shift+d 后界面无任何变化。
   */
  const pickMode = useCallback((next: ThemeMode) => setMode(next), [setMode]);

  const shortcuts = useMemo<ShortcutBinding[]>(() => [
    {
      keys: 'mod+k',
      label: '搜索页面与命令',
      group: '全局',
      // 在输入框内也需可用：mod 组合键不占用单字符，不会打断输入
      requireIdle: false,
      action: () => setPaletteOpen(true),
    },
    { keys: '?', label: '查看键盘快捷键', group: '全局', action: () => setShortcutsOpen(true) },
    { keys: 'mod+,', label: '打开界面偏好设置', group: '全局', requireIdle: false, action: () => setPreferencesOpen(true) },
    { keys: '[', label: '折叠 / 展开侧边菜单', group: '侧边栏', action: toggleSider },
    ...(presetForcesMode
      ? []
      : [
        {
          keys: 'mod+shift+d',
          label: mode === 'dark' ? '切换到亮色' : '切换到暗色',
          group: '外观',
          requireIdle: false,
          action: () => pickMode(mode === 'dark' ? 'light' : 'dark'),
        },
        { keys: 'mod+shift+f', label: '主题跟随品牌配色', group: '外观', requireIdle: false, action: follow },
      ]),
  ], [follow, mode, pickMode, presetForcesMode, toggleSider]);

  useConsoleShortcuts(shortcuts);

  const commands = useMemo<PaletteCommand[]>(() => [
    {
      key: 'command:preferences',
      title: '打开界面偏好设置',
      group: '命令',
      keywords: ['布局', '偏好', '侧栏', '宽度', '面包屑', '标签页', '小部件', 'theme', 'layout'],
      icon: <SettingOutlined />,
      hint: formatKeys('mod+,'),
      run: () => setPreferencesOpen(true),
    },
    {
      key: 'command:refresh',
      title: '重新挂载当前页面',
      group: '命令',
      keywords: ['刷新', 'reload', '重取数据'],
      run: refreshPage,
    },
    ...(presetForcesMode
      ? []
      : [
        {
          key: 'command:theme',
          title: mode === 'dark' ? '切换到亮色主题' : '切换到暗色主题',
          group: '命令',
          keywords: ['主题', '明暗', 'dark', 'light', 'theme'],
          hint: formatKeys('mod+shift+d'),
          run: () => pickMode(mode === 'dark' ? 'light' : 'dark'),
        },
        {
          key: 'command:theme-follow',
          title: '主题跟随品牌配色',
          group: '命令',
          keywords: ['品牌', 'colorScheme', '跟随'],
          hint: formatKeys('mod+shift+f'),
          run: follow,
        },
      ]),
    {
      key: 'command:sider',
      title: collapsed ? '展开侧边菜单' : '折叠侧边菜单',
      group: '命令',
      keywords: ['侧栏', '菜单', '折叠'],
      hint: formatKeys('['),
      run: toggleSider,
    },
    {
      key: 'command:shortcuts',
      title: '查看键盘快捷键',
      group: '命令',
      keywords: ['快捷键', '帮助', '按键'],
      hint: formatKeys('?'),
      run: () => setShortcutsOpen(true),
    },
    {
      key: 'command:tour',
      title: '界面导览',
      group: '命令',
      keywords: ['导览', '新手', '介绍', 'tour', '怎么用'],
      run: openTour,
    },
    {
      key: 'command:profile',
      title: '个人设置',
      group: '命令',
      keywords: ['资料', '口令', 'MFA'],
      icon: <UserOutlined />,
      run: () => navigate('/profile'),
    },
    {
      key: 'command:logout',
      title: '退出登录',
      group: '命令',
      keywords: ['登出', '注销'],
      icon: <LogoutOutlined />,
      run: onLogout,
    },
  ], [collapsed, follow, mode, navigate, onLogout, openTour, pickMode, presetForcesMode, refreshPage, toggleSider]);

  const closeTab = useCallback(
    (path: string) => {
      const suggestion = close(path);
      if (path !== pathname) {
        return;
      }
      if (suggestion && suggestion !== pathname) {
        navigate(suggestion);
        return;
      }
      /*
       * 关的是当前页而旁边已经没标签可跳：把当前页重新记回去。
       * 留着「人在这一页、标签栏却是空的」这一中间态更难解释；真想清空请用下拉里的「关闭全部」。
       */
      const current = resolveTab(pathname);
      if (current) {
        remember(current);
      }
    },
    [close, navigate, pathname, remember, resolveTab],
  );

  const crumbs = useMemo(() => {
    const crumb = breadcrumbOf(model, TAB_ROUTES, pathname);
    const items: { label: string; icon?: ReactNode; path?: string }[] = [];
    if (prefs.breadcrumb.showHome) {
      items.push({ label: translate('首页'), path: '/dashboard', icon: <HomeOutlined /> });
    }
    if (crumb.group) {
      items.push({
        label: translate(crumb.group),
        icon: model.groups.find((group) => group.title === crumb.group)?.icon,
      });
    }
    items.push({ label: translate(crumb.title), icon: crumb.icon });
    // 关掉图标这一档就整列去掉，而不是留一个空位：面包屑的缩进全靠图标对齐
    const shown = prefs.breadcrumb.showIcon ? items : items.map((item) => ({ ...item, icon: undefined }));
    return prefs.breadcrumb.show ? shown : [];
  }, [model, pathname, prefs.breadcrumb, translate]);

  const tabIcons = useMemo(
    () => Object.fromEntries(tabs.map((tab) => [tab.path, resolveNavLeaf(TAB_ROUTES, tab.path).icon])),
    [tabs],
  );
  const translatedTabs = useMemo(
    () => tabs.map((tab) => ({ path: tab.path, title: translate(tab.title) })),
    [tabs, translate],
  );

  const siderWidth = siderCollapsed
    ? prefs.siderCollapsedWidth
    : groupsInRail
      ? prefs.siderCollapsedWidth + prefs.siderWidth
      : prefs.siderWidth;
  /*
   * 混合布局下侧栏只列当前分组：概览这类没有分组的顶层页没有可列内容，
   * 此时不渲染空侧栏，把该宽度全部让给页面。
   */
  const siderVisible = !mobile && !(groupsInHeader && !shownGroup);

  const nestedMenu = (
    <Menu
      mode="inline"
      items={nestedItems}
      selectedKeys={[selectedKey]}
      openKeys={siderCollapsed ? [] : openKeys}
      onOpenChange={onOpenChange}
      onClick={onMenuClick}
      style={{ borderInlineEnd: 'none', paddingTop: 8 }}
    />
  );

  const flatMenu = (
    <Menu
      mode="inline"
      items={buildLeafItems(sectionItems, translate)}
      selectedKeys={[selectedKey]}
      onClick={onMenuClick}
      style={{ borderInlineEnd: 'none', paddingTop: 8 }}
    />
  );

  const railMenu = (
    <div className="nx-twocol">
      <Menu
        className="nx-twocol-rail"
        mode="inline"
        items={railItems}
        selectedKeys={shownGroup ? [`${GROUP_PREFIX}${shownGroup.title}`] : [selectedKey]}
        onClick={onMenuClick}
        style={{ width: prefs.siderCollapsedWidth }}
      />
      <div className="nx-twocol-panel">{flatMenu}</div>
    </div>
  );

  const headerNav = (
    <Menu
      className="nx-header-nav"
      mode="horizontal"
      items={groupItems}
      selectedKeys={[selectedKey]}
      onClick={onMenuClick}
      style={twoRowHeader ? { borderBottom: 'none' } : { flex: 1, minWidth: 0, borderBottom: 'none' }}
    />
  );

  const widgets = (
    <HeaderWidgets
      widgets={prefs.widgets}
      mobile={mobile}
      mode={mode}
      brandMode={brandMode}
      userPicked={userPicked}
      onPickMode={pickMode}
      onFollowBrand={follow}
      locale={locale}
      locales={locales}
      onLocale={setLocale}
      localeHint="只翻导航、面包屑与标签页标题（console 命名空间词条）；页面正文仍是内置中文"
      fullscreenSupported={fullscreenSupported}
      fullscreen={fullscreen}
      onFullscreen={toggleFullscreen}
      onSearch={() => setPaletteOpen(true)}
      onRefresh={refreshPage}
      onShortcuts={() => setShortcutsOpen(true)}
      onPreferences={() => setPreferencesOpen(true)}
      presetName={presetLabel(preset)}
      modeLocked={presetForcesMode}
    />
  );

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Layout.Header
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: mobile ? 8 : 12,
          height: prefs.headerHeight,
          lineHeight: `${prefs.headerHeight}px`,
          borderBottom: 'var(--nx-line-width, 1px) solid var(--nx-line)',
          position: fixed ? 'sticky' : 'static',
          top: 0,
          zIndex: 10,
          paddingInline: mobile ? 12 : 20,
        }}
      >
        {/*
          折叠/开合导航必须是真按钮：挂 onClick 的 span 无法通过键盘到达，而快捷键 [ 只在
          焦点不在输入框时生效，读屏用户也无法得知存在该快捷键。图标自带的 aria-label 是
          英文的 menu-fold / menu-unfold，用中文覆盖，措辞与命令面板中的对应命令保持一致。
          边框/底色/内边距清零，盒子仍为原有的 16px 图标，顶栏排版不变。
        */}
        <button
          type="button"
          onClick={toggleSider}
          data-tour="nav"
          aria-label={
            mobile
              ? drawerOpen ? '关闭导航菜单' : '打开导航菜单'
              : siderCollapsed ? '展开侧边菜单' : '折叠侧边菜单'
          }
          aria-expanded={mobile ? drawerOpen : !siderCollapsed}
          style={{
            cursor: 'pointer',
            fontSize: 16,
            display: 'flex',
            alignItems: 'center',
            color: 'var(--nx-text)',
            border: 'none',
            background: 'transparent',
            padding: 0,
          }}
        >
          {siderCollapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />}
        </button>
        {!brandInSider ? (
          <BrandMark
            logoLight={brand.logoLightUrl}
            logoDark={brand.logoDarkUrl}
            name={brand.platformName || 'NexusIAM'}
            variant="header"
          />
        ) : null}
        {/* 窄屏无法容纳两个名称，租户名保留在侧栏抽屉副标题，此处优先隐藏 */}
        {user?.tenantName && !mobile && !compactHeader ? (
          <Typography.Text type="secondary" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
            / {user.tenantName}
          </Typography.Text>
        ) : null}

        {/*
          分组菜单自己就是那块弹性区域，再摆一个 flex:1 的占位块等于两个同权重的弹性项
          平分剩余空间 —— 窄窗口下菜单只拿到一半，本来就紧的宽度再折半。
        */}
        {groupsInHeader && !twoRowHeader && !mobile ? headerNav : <div style={{ flex: 1 }} />}

        {widgets}

        <span data-tour="tenant" style={{ display: 'flex' }}>
          <TenantSwitcher />
        </span>

        <Dropdown
          trigger={['click']}
          menu={{
            items: [
              // 顶栏收掉名字的那一档，把名字挪进菜单头一行，否则紧凑档下无从确认当前登录的是谁
              ...(compactHeader && (user?.displayName || user?.username)
                ? [{
                  key: 'whoami',
                  disabled: true,
                  label: (
                    <span style={{ fontSize: 12 }}>
                      {user?.displayName || user?.username}
                      {user?.tenantName ? ` · ${user.tenantName}` : ''}
                    </span>
                  ),
                }, { type: 'divider' as const }]
                : []),
              {
                key: 'profile',
                icon: <UserOutlined />,
                label: '个人设置',
                onClick: () => navigate('/profile'),
              },
              {
                key: 'preferences',
                icon: <SettingOutlined />,
                label: '界面偏好设置',
                onClick: () => setPreferencesOpen(true),
              },
              { type: 'divider' },
              {
                key: 'logout',
                icon: <LogoutOutlined />,
                label: '退出登录',
                onClick: onLogout,
              },
            ],
          }}
        >
          {/*
            antd 给 Header 设了 line-height = 顶栏高，Space 的 item 会继承它 ——
            于是 26px 的头像外面套着一个 52px 高的行盒，居中后反而比顶栏还高出半像素。
            收成 lineHeight:1 让这块贴着头像本身：点击区不再是看不见的一条竖槽，
            导览遮罩也不会因为 y<0 把上边界算到视口外（rc-tour 的 Mask 会把那个负值
            直接写进 <rect height>，控制台报「A negative value is not valid」）。
          */}
          <Space style={{ cursor: 'pointer', alignSelf: 'center', lineHeight: 1 }} size={8} data-tour="account">
            <Avatar size={26} src={user?.avatar} icon={<UserOutlined />} style={{ background: 'var(--nx-inverse-bg)', color: 'var(--nx-inverse-text)' }} />
            {!mobile && !compactHeader ? (
              <span style={{ fontSize: 13, whiteSpace: 'nowrap' }}>{user?.displayName || user?.username || '未登录'}</span>
            ) : null}
          </Space>
        </Dropdown>
      </Layout.Header>

      {twoRowHeader && !mobile ? (
        <div
          className="nx-subheader"
          style={{ position: fixed ? 'sticky' : 'static', top: prefs.headerHeight, zIndex: 9 }}
        >
          {headerNav}
        </div>
      ) : null}

      <Layout>
        {siderVisible ? (
          <Layout.Sider
            width={siderWidth}
            collapsedWidth={prefs.siderCollapsedWidth}
            collapsed={siderCollapsed}
            breakpoint="lg"
            onCollapse={(value) => setCollapsed(value)}
            trigger={null}
            style={{
              borderRight: 'var(--nx-line-width, 1px) solid var(--nx-line)',
              overflow: 'auto',
              ...(fixed
                ? { height: `calc(100vh - ${headerTotal}px)`, position: 'sticky', top: headerTotal }
                : {}),
            }}
          >
            {brandInSider ? (
              <BrandMark
                logoLight={brand.logoLightUrl}
                logoDark={brand.logoDarkUrl}
                name={brand.platformName || 'NexusIAM'}
                variant="sider"
                compact={siderCollapsed}
              />
            ) : null}
            {/*
             * 侧栏列什么由 shape 决定，且必须与偏好面板上那句描述对得上：
             * 混合两档的分组已经在顶栏，侧栏就只剩当前分组的页面列（画回完整嵌套树
             * 等于同一批分组在顶栏和侧栏各列一遍，用户关掉顶栏那排也察觉不到变化）。
             */}
            {groupsInHeader ? flatMenu : groupsInRail && !siderCollapsed ? railMenu : nestedMenu}
          </Layout.Sider>
        ) : null}

        {/*
          内容层刻意不给 overflow。它没有定高，overflow:auto 永远不会真的滚起来（滚的是
          document），却足以把自己变成 sticky 的滚动容器 —— 页面里任何吸顶元素
          （登录页配置的分节导航与实时预览）都会因此失效，跟着内容一起划走。
        */}
        <Layout.Content>
          <ActingTenantBanner />
          <TenantScopeBanner sessionTenantCode={user?.tenantCode} />
          {prefs.tabs.show && !mobile && translatedTabs.length > 0 ? (
            <TabBar
              tabs={translatedTabs}
              active={pathname}
              icons={tabIcons}
              showIcon={prefs.tabs.showIcon}
              onSelect={navigate}
              onClose={closeTab}
              onCloseOthers={closeOthers}
              onCloseAll={closeAll}
              onRefresh={refreshPage}
            />
          ) : null}
          {crumbs.length > 0 ? <BreadcrumbBar items={crumbs} onNavigate={navigate} /> : null}
          {/*
            水印只铺内容层，不覆盖顶栏与侧栏：导航须始终清晰可点击，而需追溯的是被截图外传的名单与凭据。
            antd Watermark 将文字渲染进一张 base64 背景图，无法选中也无法删除，比叠加一层 div 更可靠。
          */}
          <Watermark
            rootClassName="nx-watermark"
            /*
             * antd 给水印根节点固定设置了 overflow:hidden。它是不透明的滚动容器，页面内所有
             * position:sticky 都会因此失效（登录页配置的分节导航与预览首先受影响）。
             * 水印本身是一张 left/top 归零、宽高 100% 的绝对定位背景层，盒子从不超出
             * 根节点，裁剪在该参数下没有作用；放开 overflow 不会使水印溢出。
             * style 在 antd 内部覆盖 fixedStyle，且其防篡改回调回填的也是该值。
             */
            style={{ overflow: 'visible' }}
            content={prefs.watermark ? watermarkText : undefined}
            font={{ color: mode === 'dark' ? 'rgba(255,255,255,0.055)' : 'rgba(0,0,0,0.05)', fontSize: 13 }}
            gap={[140, 120]}
            rotate={-22}
          >
            <RouteErrorBoundary
              resetKey={`${pathname}:${reloadSeq}`}
              onRetry={refreshPage}
              onHome={() => navigate('/dashboard')}
            >
              <Suspense key={reloadSeq} fallback={<PageLoading />}>
                <Outlet />
              </Suspense>
            </RouteErrorBoundary>
          </Watermark>
          {/*
            回到顶部。长表格滚到底之后想换筛选条件，得先滚回页首那一排控件。
            不传 target：外层 Layout 是 minHeight: 100vh 而不是定高，五种布局形状下
            滚动条都在 document 上，内容层自己从来不滚 —— 指过去这颗按钮永远不会亮。
          */}
          <FloatButton.BackTop
            visibilityHeight={320}
            icon={<VerticalAlignTopOutlined />}
            aria-label="回到顶部"
          />
        </Layout.Content>
      </Layout>

      <Drawer
        placement="left"
        size={Math.max(232, Math.min(prefs.siderWidth, 300))}
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        closable={false}
        title={brand.platformName || 'NexusIAM'}
        extra={user?.tenantName ? (
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>{user.tenantName}</Typography.Text>
        ) : null}
        styles={{ body: { padding: 0, overflow: 'auto' } }}
      >
        {/* 窄屏永远用「分组 → 页面」嵌套菜单：抽屉里放不下双列，而横向分组菜单在 375px 上会整排溢出 */}
        {nestedMenu}
      </Drawer>

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} commands={commands} />
      <ShortcutsModal open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} bindings={shortcuts} />
      <PreferencesDrawer
        open={preferencesOpen}
        onClose={() => setPreferencesOpen(false)}
        onOpenShortcuts={() => setShortcutsOpen(true)}
        onOpenPalette={() => setPaletteOpen(true)}
      />
      <ConsoleTour />
    </Layout>
  );
}

function PageLoading() {
  return (
    <div style={{ display: 'flex', justifyContent: 'center', padding: '80px 0' }}>
      <Spin />
    </div>
  );
}

/**
 * 「入口租户 ≠ 会话租户」的常驻告警。
 *
 * <p>后端 {@code SecurityUtils.currentTenantId()} 认证后一律取主体自身的租户，请求头 / 路径 / 域名
 * 仅在未认证时兜底；因此从 B 的入口访问 A 的数据是完全合法的请求，不报错也不留痕，
 * 而顶栏将两者并排显示：左侧平台名来自入口租户的品牌，右侧租户名来自会话。
 * 不提供该提示时，这种错位只能由运维自行察觉。</p>
 *
 * <p>顶栏的租户切换器不能消除该错位，两者是不同维度：切换器修改的是<b>数据作用域</b>
 * （平台管理员以目标租户身份读写，并留下审计），品牌与文案仍取自入口租户，会话也仍
 * 属于原租户。要使两者一致，只能退出登录后从当前入口重新登录一次：会话 Cookie 按租户拆分，
 * 目标租户已有会话时切换后直接进入；退出只影响当前租户，其他租户的登录状态保留。</p>
 *
 * <p>不可关闭：关闭后界面看起来完全正常，入口租户与会话租户的错位会被掩盖。</p>
 */
function TenantScopeBanner({ sessionTenantCode }: { sessionTenantCode?: string }) {
  const resolution = useTenantResolution();
  if (!hasTenantScopeConflict(resolution, sessionTenantCode)) {
    return null;
  }
  const entry = resolution.requested ?? resolution.resolved;
  return (
    <Alert
      type="error"
      showIcon
      banner
      title={`当前入口指向租户「${entry}」，但登录会话属于租户「${sessionTenantCode}」`}
      description="品牌与页面文案取自入口租户，数据则按登录会话所属的租户读写（平台管理员切换数据作用域后另见上方横幅），两者不是同一个租户。请退出登录后从当前入口重新登录，会话会按租户当前的编码重发。退出只影响当前租户，其它租户的登录状态保留。"
    />
  );
}

function readCollapsed(): boolean {
  try {
    return localStorage.getItem(SIDER_COLLAPSED_KEY) === 'collapsed';
  } catch {
    return false;
  }
}

function writeCollapsed(collapsed: boolean): void {
  try {
    localStorage.setItem(SIDER_COLLAPSED_KEY, collapsed ? 'collapsed' : 'expanded');
  } catch {
    // 隐私模式下 localStorage 会抛：折叠仍然生效，只是下次进来不记得
  }
}
