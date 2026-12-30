import { lazy, Suspense, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  BrowserRouter,
  Link,
  Navigate,
  Outlet,
  Route,
  Routes,
  useLocation,
  useSearchParams,
} from 'react-router-dom';
import { App as AntdApp, ConfigProvider, Spin } from 'antd';
import { authApi } from '@/api/auth';
import { CONSOLE_NAMESPACES } from '@/api/i18n';
import { entryRedirect } from '@/pages/login/redirect';
import { appRoutes } from '@/routes';
import { BrandProvider, useBrand } from '@/store/brand';
import { FeedbackBridge } from '@/store/feedback';
import { I18nProvider, LocaleProvider, antdLocaleOf, useLocale } from '@/store/i18n';
import { SessionProvider, useSession } from '@/store/session';
import { ThemeProvider, useThemeMode } from '@/store/theme';
import { portalThemeScope, presetRootVars, resolveConsoleTheme } from '@/theme/tokens';
import { tenantBasename, withTenantBase } from '@/utils/tenant';

/*
 * 控制台外壳必须懒加载：它即时导入会把 Menu / Layout / Watermark / Tour / Drawer 以及
 * 命令面板、偏好抽屉、租户切换器整条依赖图钉在入口上，于是匿名的登录页也要为这些
 * 它永远不渲染的组件付下载与解析成本。外层已有 Suspense，加载态与懒加载页面一致。
 */
const ConsoleLayout = lazy(() =>
  import('@/layouts/ConsoleLayout').then((module) => ({ default: module.ConsoleLayout })),
);
const LoginPage = lazy(() => import('@/pages/login/LoginPage'));
const RegisterPage = lazy(() => import('@/pages/login/RegisterPage'));
const ProfilePage = lazy(() => import('@/pages/ProfilePage'));
const NotFoundPage = lazy(() => import('@/pages/NotFoundPage'));
/** 只有魔法链接命中强制改密时才用得上，命名导出所以套一层适配 */
const ChangePasswordStep = lazy(() =>
  import('@/pages/login/ChangePasswordStep').then((module) => ({ default: module.ChangePasswordStep })),
);

export default function App() {
  return (
    <BrandProvider>
      <ThemeProvider>
        <LocaleProvider>
          <ThemedApp />
        </LocaleProvider>
      </ThemeProvider>
    </BrandProvider>
  );
}

function ThemedApp() {
  const { brand } = useBrand();
  const { mode } = useThemeMode();
  const { locale } = useLocale();
  /*
   * 品牌异步到达、用户又能随时切明暗，主题必须跟着重算；
   * useMemo 避免每次渲染都重建整套 token（getDesignToken 要跑一遍完整派生算法）。
   * 预设本身来自 brand.themePreset，所以 brand 变化已经覆盖了换预设这一路。
   */
  const resolved = useMemo(() => resolveConsoleTheme(brand, mode), [brand, mode]);
  const { config, token, primary, ink, primaryText, brandText, baseline } = resolved;

  /*
   * 把当前主题投影到根节点的 CSS 变量上，给所有手写样式与原生元素用。
   *
   * 它们不是 antd 组件，拿不到 colorPrimary；而 antd 的 cssVar 把 --ant-* 挂在组件根节点上，
   * 手写的 .nx-section 之类也继承不到该作用域。所以这里统一写一份到 documentElement。
   *
   * 不能只写 --nx-primary / --nx-primary-ink 两项：global.css 里 18 个中性色变量会
   * 永远停在黑白灰，换预设时 antd 组件变了而手写外壳没变，页面裂成两套观感。
   * 预设模式下整套中性色、圆角、阴影、动效时长都跟着走，一个真值。
   *
   * mono 基线刻意不写中性色：global.css 的 :root / [data-theme='dark'] 与 NEUTRAL 逐值相等，
   * 而 antd 派生会给出 rgba(38,38,38,0.88) 这类带透明度的等价值，压在彩色底上就不再等价。
   */
  useEffect(() => {
    const root = document.documentElement;
    const vars = baseline
      ? {
        '--nx-primary': primary,
        '--nx-primary-ink': ink,
        '--nx-primary-text': primaryText,
        '--nx-brand-text': brandText,
      }
      : presetRootVars(token, primary, ink, primaryText, brandText);
    /*
     * 租户显式写的 CSS 变量（品牌配置里的「主题令牌」，后端编译进 cssVariables）优先。
     *
     * BrandProvider 是本组件的父级，它的同名 effect 天然晚于这里执行，所以「后写覆盖先写」
     * 本来也让租户值赢 —— 但那是父子挂载顺序的副产品，一旦有人调整 Provider 嵌套就静默反转。
     * 这里直接跳过租户已显式声明的键，优先级写在代码里而不是依赖 effect 时序。
     */
    const explicit = brand.cssVariables ?? {};
    const declared = new Set(Object.keys(explicit).map((name) => (name.startsWith('--') ? name : `--${name}`)));
    const applied: string[] = [];
    Object.entries(vars).forEach(([key, value]) => {
      if (!declared.has(key)) {
        root.style.setProperty(key, value);
        applied.push(key);
      }
    });
    return () => {
      applied.forEach((key) => root.style.removeProperty(key));
    };
  }, [baseline, token, primary, ink, primaryText, brandText, brand.cssVariables]);

  return (
    <ConfigProvider locale={antdLocaleOf(locale)} theme={config} {...resolved.props}>
      <AntdApp>
        <FeedbackBridge />
        {/* basename 让 /t/{租户编码} 成为整站前缀：55 条路由与所有 Link / Navigate 自动继承，
            不必逐条改。写成普通函数调用而不是 hook，是因为 BrandProvider 包在 Router 外面，
            品牌请求比 Router 上下文更早发出，任何 useXxx 在那一层都拿不到。 */}
        <BrowserRouter basename={tenantBasename()}>
          <SessionProvider>
            <Suspense fallback={<CenteredSpin />}>
              <Routes>
                {/* 门户（匿名）路由：只拉 common/login/register 三张词条表 */}
                <Route element={<PortalTheme><I18nProvider><Outlet /></I18nProvider></PortalTheme>}>
                  <Route path="/login" element={<LoginPage />} />
                  <Route path="/login/magic" element={<MagicLinkLanding />} />
                  <Route path="/register" element={<RegisterPage />} />
                </Route>
                {/*
                 * 控制台也套一层词条作用域（common/console），但只到外壳这一层：导航标题、
                 * 面包屑、标签页标题走 t()，页面正文仍是路由表里的内置中文。
                 * 不跟门户共用一张表，是为了不把登录页那几百条词条拖进运营界面的每次取词里。
                 */}
                <Route element={<RequireAuth><I18nProvider namespaces={CONSOLE_NAMESPACES}><ConsoleLayout /></I18nProvider></RequireAuth>}>
                  <Route index element={<EntryRedirect />} />
                  {appRoutes.map((route) => (
                    <Route key={route.path} path={route.path} element={route.element} />
                  ))}
                  <Route path="/profile" element={<ProfilePage />} />
                  <Route path="*" element={<NotFoundPage />} />
                </Route>
              </Routes>
            </Suspense>
          </SessionProvider>
        </BrowserRouter>
      </AntdApp>
    </ConfigProvider>
  );
}

/**
 * 门户的主题隔离层。
 *
 * <p>登录 / 注册 / 魔法链接是**终端用户看到的页面**，观感由租户品牌决定：
 * 用哪套内置预设、什么主色、什么圆角，都取自 {@code brand}。明暗档取生效值 ——
 * 预设锁档时由预设说了算，mono 基线下跟随品牌 colorScheme，访客点过登录页右上角那两档
 * 则以他的选择为准。品牌配置页中的预览展示不含本机偏好的默认外观。</p>
 *
 * <p>{@code inherit: false} 是这里的关键：antd 的嵌套 ConfigProvider 默认**合并**父级 token
 * 与 components，只写一份主题盖不住父级那些额外的键（colorBgContainer、lineWidth、
 * boxShadowTertiary…）。断开继承后才仅按门户自身的配置渲染。</p>
 *
 * <p>浮层跟着一起收进来：Select 下拉与协议弹窗默认挂在 body 上，那是隔离层之外，
 * 会拿着控制台的中性色画在门户里。getPopupContainer 同时管这两者（Modal 未显式传
 * getContainer 时也取它），所以不需要逐个组件去改。</p>
 */
function PortalTheme({ children }: { children: ReactNode }) {
  const { brand } = useBrand();
  const { mode } = useThemeMode();
  const holder = useRef<HTMLDivElement>(null);
  const resolved = useMemo(() => resolveConsoleTheme(brand, mode), [brand, mode]);
  const config = useMemo(() => ({ ...resolved.config, inherit: false as const }), [resolved]);
  const scope = useMemo(
    () => portalThemeScope(mode, resolved.primary, resolved),
    [mode, resolved],
  );

  return (
    <ConfigProvider theme={config} {...resolved.props} getPopupContainer={() => holder.current ?? document.body}>
      <div
        ref={holder}
        data-theme={mode}
        style={{ ...scope, position: 'relative', minHeight: '100vh' }}
      >
        {children}
      </div>
    </ConfigProvider>
  );
}

/** 未登录时把用户送去登录页，并把原地址带上以便登录后回跳。 */
function RequireAuth({ children }: { children: ReactNode }) {
  const { user, loading } = useSession();
  const location = useLocation();

  if (loading) {
    return <CenteredSpin />;
  }
  if (!user) {
    const redirect = encodeURIComponent(location.pathname + location.search);
    return <Navigate to={`/login?redirect=${redirect}`} replace />;
  }
  return <>{children}</>;
}

/**
 * 控制台入口（{@code /}）的出口：有可用 {@code ?redirect=} 就整页跳过去，没有就退回首页。
 *
 * <p>为什么不是 {@code <Navigate>}：回跳目标常常是 {@code /oauth2/authorize?…} 这类协议地址，
 * 它必须由后端的授权服务器过滤器链处理，React Router 只能把它当成一条找不到的路由。
 * 登录页那边已经用了硬跳转（见 LoginPage 的 handleResult），入口这一跳必须用同样的手段，
 * 否则 SSO 的回跳会在最后一米变成控制台首页。</p>
 *
 * <p>{@code window.location.replace} 而不是 {@code assign}：退回到 {@code /} 时不应该再被
 * 同一个 redirect 接住一遍，否则登录后点击后退即被重定向回应用。</p>
 */
function EntryRedirect() {
  const [searchParams] = useSearchParams();
  const target = entryRedirect(searchParams.get('redirect'));
  const href = target ? withTenantBase(target) : null;
  // StrictMode 的双调用与 Fast Refresh 会把同一次跳转执行两遍；replace 重复执行是
  // 拿同一个地址覆盖自己，看起来没代价，但会把上面那句「不留历史」变成一次真实的重定向环
  const handedOff = useRef(false);

  useEffect(() => {
    if (!href || handedOff.current) {
      return;
    }
    handedOff.current = true;
    window.location.replace(href);
  }, [href]);

  if (!href) {
    return <Navigate to="/dashboard" replace />;
  }
  return <CenteredSpin tip="正在返回应用…" />;
}

/**
 * Magic Link 落地页：邮件里的链接带 token 打到这里，验完直接进控制台。
 *
 * <p>从外部身份源同步进来的账号没有口令可同步（{@code nxi_credential} 里根本没有行），后端把它们
 * 标成首登必须设置口令，于是这条路上验票成功返回的不是 SUCCESS，而是 MUST_CHANGE_PASSWORD
 * 加一张一次性改密票据。落地页必须就地接管：魔法链接票据在后端第一行就被消费掉了，
 * 提示「请在登录页继续」会让用户无路可走——回登录页也没有口令可输。</p>
 */
function MagicLinkLanding() {
  const [searchParams] = useSearchParams();
  const token = searchParams.get('token');
  const { setUser } = useSession();
  const [state, setState] = useState<LandingState>({ status: 'working' });
  // 票据一次即焚：后端 verifyMagicLink 第一行就调 oneTimeTokenService.consume() 把它作废。
  // effect 一旦重跑（StrictMode 的双调用、Fast Refresh、路由重挂载），第二次调用必然失败，
  // 于是把「链接已失效，请重新申请」甩给一个手持有效链接的用户。
  // 按 token 值记录而不是布尔量：换成一封新邮件里的链接时仍然要放行。
  const consumedToken = useRef<string | null>(null);

  useEffect(() => {
    if (!token) {
      setState({ status: 'message', message: '链接缺少 token 参数' });
      return;
    }
    if (consumedToken.current === token) {
      return;
    }
    consumedToken.current = token;
    authApi
      .magicLinkVerify(token)
      .then((result) => {
        if (result.status === 'SUCCESS' && result.user) {
          setUser(result.user);
          // 整页跳转绕过 React Router，basename 管不着，必须显式补前缀：
          // 否则从 /t/x/login/magic 登录成功的用户会被甩回默认租户的控制台
          window.location.replace(withTenantBase('/dashboard'));
          return;
        }
        if (result.passwordChangeToken) {
          setState({ status: 'password', passwordChangeToken: result.passwordChangeToken });
          return;
        }
        // MFA_REQUIRED 这类结果需要走完整登录流程，不能在落地页里半途接管
        setState({ status: 'message', message: '链接已验证，但仍需完成登录，请在登录页继续' });
      })
      .catch((error: unknown) => {
        setState({
          status: 'message',
          message: error instanceof Error ? error.message : '链接已失效，请重新申请',
        });
      });
  }, [token, setUser]);

  return (
    <div style={{ minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
      {state.status === 'working' ? (
        <CenteredSpin tip="正在登录…" />
      ) : state.status === 'password' ? (
        <div style={{ width: 360, padding: '0 16px' }}>
          <ChangePasswordStep
            forced
            passwordChangeToken={state.passwordChangeToken}
            onDone={() => setState({ status: 'message', message: '口令已设置，请返回登录页用新口令登录' })}
          />
        </div>
      ) : (
        <div style={{ textAlign: 'center' }}>
          <div style={{ fontSize: 15, marginBottom: 12 }}>{state.message}</div>
          {/* Link 而不是 <a href>：它继承 basename，租户前缀自动带上，
              不依赖调用方记得再调一次 withTenantBase */}
          <Link to="/login">返回登录页</Link>
        </div>
      )}
    </div>
  );
}

/** 落地页状态：验票中 / 需要先设置口令 / 一句提示（失败与设置完成共用） */
type LandingState =
  | { status: 'working' }
  | { status: 'password'; passwordChangeToken: string }
  | { status: 'message'; message: string };

function CenteredSpin({ tip }: { tip?: string }) {
  return (
    <div style={{ minHeight: '60vh', display: 'flex', flexDirection: 'column', gap: 12, alignItems: 'center', justifyContent: 'center' }}>
      <Spin />
      {tip ? <span style={{ color: 'var(--nx-muted)', fontSize: 13 }}>{tip}</span> : null}
    </div>
  );
}
