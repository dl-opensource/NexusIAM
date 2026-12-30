import { useEffect, useMemo, useState } from 'react';
import { Button, Divider, Space } from 'antd';
import {
  ApartmentOutlined,
  CloudOutlined,
  DingdingOutlined,
  GithubOutlined,
  GlobalOutlined,
  GoogleOutlined,
  IdcardOutlined,
  KeyOutlined,
  QqOutlined,
  SafetyCertificateOutlined,
  SwapOutlined,
  TeamOutlined,
  WechatOutlined,
  WeiboOutlined,
  WindowsOutlined,
} from '@ant-design/icons';
import { upstreamApi, type PublicProvider } from '@/api/upstream';
import type { SocialProvider } from '@/api/auth';

/** antd 图标组件的类型；比手写 ComponentType<{style?: …}> 更可靠，后者与图标自带的 propTypes 不匹配。 */
type IconComponent = typeof GlobalOutlined;

/** 归一化后的按钮：code 用来与可用性端点对齐，其余字段只负责展示。 */
interface ResolvedButton {
  code: string;
  label?: string;
  icon?: string;
  logo?: string;
  sort: number;
  /** 可用性端点里对应的那一条；找不到就说明这个上游当前发起不了登录 */
  provider?: PublicProvider;
}

function textOrUndefined(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value : undefined;
}

function numberOr(value: unknown, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

/** 配置里的一条 → 归一化描述；没有指向上游编码的、以及管理员关了「显示」的，直接丢掉。 */
function resolveConfigured(raw: SocialProvider | null | undefined, index: number): ResolvedButton | null {
  if (raw == null) {
    return null;
  }
  const code = textOrUndefined(raw.idpCode);
  if (!code || raw.enabled === false) {
    return null;
  }
  return {
    code,
    label: textOrUndefined(raw.label),
    icon: textOrUndefined(raw.icon),
    logo: textOrUndefined(raw.logo),
    sort: numberOr(raw.sort, index),
  };
}

export interface UpstreamButtonsProps {
  /** 后端按域名解析出的租户编码；/sso/** 不看 Host，必须显式带上 */
  tenantCode?: string;
  /** 登录成功后要回到的站内地址，原样交给后端 FederationRedirectGuard 校验 */
  redirect: string;
  disabled?: boolean;
  /**
   * 登录页配置中的第三方按钮列表，决定「有哪些按钮、名称、图标与顺序」。
   *
   * 未配置（undefined 或空数组）时退回可用性端点的全量结果：租户从未修改该项时，
   * 身份联邦中 show_on_login_page=1 的上游仍须可登录，把「未配置」视为「全部关闭」
   * 会使既有租户的登录入口不再显示。
   */
  configured?: readonly SocialProvider[] | null;
  /** 取词函数；不传时回显内置中文，与 LoginShell 的约定一致 */
  t?: (key: string, fallback?: string) => string;
}

/**
 * 登录页的上游身份源按钮行。
 *
 * 两份数据在这里合并：
 * - 登录页配置的 socialProviders 决定按钮的**存在、文案、图标与顺序**，管理员在
 *   「品牌与登录体验 → 登录页配置 → 第三方登录按钮」中编辑的即该列表；
 * - 匿名端点 {@code GET /sso/upstream/providers} 决定**可用性**与发起登录的地址，
 *   后端已按租户、启用状态、show_on_login_page 与类型是否有适配器过滤。
 *
 * 已配置但后端判定不可用的上游渲染为禁用按钮并写明原因，而不是点击后才报错的按钮：
 * 管理员停用身份源后，门户上应显示「暂不可用」，而不是错误页。
 *
 * 是否渲染<b>不</b>再读取 login-options 的 enabledMethods：上游身份源已有自身的
 * show_on_login_page 开关，再叠加一层「租户登录方式」判断等于同一件事在两处配置，
 * 管理员在「上游身份提供方」开启开关后登录页仍无按钮，会被判定为缺陷。
 */
export function UpstreamButtons({
  tenantCode,
  redirect,
  disabled,
  configured,
  t = (key, fallback) => fallback ?? key,
}: UpstreamButtonsProps) {
  const [providers, setProviders] = useState<PublicProvider[]>([]);

  useEffect(() => {
    let alive = true;
    upstreamApi
      .publicProviders(tenantCode)
      .then((list) => {
        if (alive && Array.isArray(list)) {
          setProviders(list);
        }
      })
      // 静默接口，失败只是少一排按钮；登录页上不该为它弹错误提示
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, [tenantCode]);

  const buttons = useMemo(
    () => mergeButtons(configured, providers, redirect),
    [configured, providers, redirect],
  );

  // 一个按钮都渲染不出来时整块不出现，连分隔线都不留，
  // 避免登录页出现无内容的「或使用以下方式登录」分隔
  if (buttons.length === 0) {
    return null;
  }

  return (
    <div>
      <Divider plain style={{ margin: '2px 0 12px', fontSize: 12, color: 'var(--nx-muted)' }}>
        {t('login.orContinueWith', '或使用以下方式登录')}
      </Divider>
      <Space orientation="vertical" size={8} style={{ width: '100%' }}>
        {buttons.map((button) => {
          const target = button.provider ? targetOf(button.provider, redirect) : null;
          const reason = target ? undefined : t('login.upstream.unavailable', '暂不可用');
          return (
            <Button
              key={button.code}
              block
              size="large"
              // 无法取得发起地址即不可用，禁用并写明原因，优于让用户点击后进入错误页
              disabled={disabled === true || target === null}
              title={reason}
              onClick={() => {
                if (target) {
                  window.location.assign(target);
                }
              }}
            >
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                {button.provider?.buttonColor ? (
                  <span
                    aria-hidden
                    style={{
                      width: 8,
                      height: 8,
                      borderRadius: 'var(--nx-radius-sm, 0px)',
                      background: button.provider.buttonColor,
                      flex: 'none',
                    }}
                  />
                ) : null}
                <ButtonIcon button={button} />
                {button.label || button.provider?.buttonText || button.provider?.name || button.code}
                {reason ? <span style={{ fontSize: 12, color: 'var(--nx-faint)' }}>{reason}</span> : null}
              </span>
            </Button>
          );
        })}
      </Space>
    </div>
  );
}

/**
 * 合并配置与可用性两份数据。
 *
 * 有配置时以配置为准（顺序按 sort，同值时按配置里的先后），再逐条去可用性结果里找对应上游；
 * 没有配置时按可用性端点自己的 sortNo 排，保持既有行为。
 */
function mergeButtons(
  configured: readonly SocialProvider[] | null | undefined,
  providers: PublicProvider[],
  redirect: string,
): ResolvedButton[] {
  // 可用性结果按 code 建索引；同一个 code 只取第一条，后端本就不该下发重复项
  const byCode = new Map<string, PublicProvider>();
  providers.forEach((provider) => {
    if (provider.code && !byCode.has(provider.code)) {
      byCode.set(provider.code, provider);
    }
  });

  const resolved = (configured ?? [])
    .map((raw, index) => resolveConfigured(raw, index))
    .filter((item): item is ResolvedButton => item !== null)
    .sort((left, right) => left.sort - right.sort);

  if (resolved.length === 0) {
    return providers
      // 拼不出发起地址的上游直接不渲染：它没有可供管理员配置的文案与顺序，留着只会是一个死按钮
      .filter((provider) => provider.code && targetOf(provider, redirect) !== null)
      .map((provider) => ({
        code: provider.code,
        label: textOrUndefined(provider.buttonText) ?? textOrUndefined(provider.name),
        icon: textOrUndefined(provider.icon),
        logo: textOrUndefined(provider.logo),
        sort: numberOr(provider.sortNo, 0),
        provider,
      }))
      .sort((left, right) => left.sort - right.sort);
  }

  return resolved.map((button) => ({ ...button, provider: byCode.get(button.code) }));
}

/**
 * 拼出发起联邦登录的完整地址。
 *
 * 后端给的 authorizeUrl 可能已经带了 {@code ?tenant=}，所以追加 redirect 时要判断用
 * ? 还是 &。地址是站内相对路径，交给 window.location 整页跳转 —— 上游授权页必须由
 * 浏览器直接访问，SPA 路由接不住。
 */
function targetOf(provider: PublicProvider, redirect: string): string | null {
  const base = provider.authorizeUrl?.trim();
  if (!base || !base.startsWith('/')) {
    return null;
  }
  const joiner = base.includes('?') ? '&' : '?';
  return `${base}${joiner}redirect=${encodeURIComponent(redirect)}`;
}

/** 图标优先级：配置里的图片地址 → 配置里的图标名 → 上游自己的图片与图标名 → 类型图标 → 地球。 */
function ButtonIcon({ button }: { button: ResolvedButton }) {
  const logo = button.logo || button.provider?.logo || undefined;
  if (logo && isSafeImageUrl(logo)) {
    return (
      <img src={logo} alt="" width={16} height={16} style={{ objectFit: 'contain', flex: 'none' }} />
    );
  }
  const named = (button.icon || button.provider?.icon || '').trim().toLowerCase();
  // 变量名必须首字母大写：JSX 把小写标签当成 HTML 内置元素，不会去查这个变量
  const Icon =
    (named ? ICONS[named] : undefined) ??
    TYPE_ICONS[(button.provider?.type ?? '').toUpperCase()] ??
    GlobalOutlined;
  return <Icon style={{ fontSize: 16, flex: 'none' }} />;
}

/** 只允许站内相对路径与 http(s) 绝对地址；javascript: 之类的伪协议不能进 img 的 src。 */
function isSafeImageUrl(value: string): boolean {
  return value.startsWith('/') || value.startsWith('http://') || value.startsWith('https://');
}

/**
 * icon 字段支持的取值。
 *
 * 这里刻意不做「任意字符串 → 任意图标」的动态解析：登录页是匿名可达的凭据页面，
 * 把数据库里的字符串直接当组件名反射，等于给 login-page:write 权限的人一条注入渲染内容的路。
 * 白名单之外一律退回类型图标。
 */
const ICONS: Record<string, IconComponent | undefined> = {
  dingtalk: DingdingOutlined,
  dingding: DingdingOutlined,
  feishu: CloudOutlined,
  lark: CloudOutlined,
  wecom: WechatOutlined,
  wechat: WechatOutlined,
  qq: QqOutlined,
  weibo: WeiboOutlined,
  github: GithubOutlined,
  google: GoogleOutlined,
  entra: WindowsOutlined,
  azure: WindowsOutlined,
  oidc: KeyOutlined,
  oauth2: SwapOutlined,
  saml: SafetyCertificateOutlined,
  cas: SafetyCertificateOutlined,
  ldap: ApartmentOutlined,
  idcard: IdcardOutlined,
  team: TeamOutlined,
  cloud: CloudOutlined,
  global: GlobalOutlined,
};

const TYPE_ICONS: Record<string, IconComponent | undefined> = {
  DINGTALK: DingdingOutlined,
  FEISHU: CloudOutlined,
  WECOM: WechatOutlined,
  WECHAT: WechatOutlined,
  QQ: QqOutlined,
  WEIBO: WeiboOutlined,
  GITHUB: GithubOutlined,
  GOOGLE: GoogleOutlined,
  ENTRA: WindowsOutlined,
  OIDC: KeyOutlined,
  OAUTH2: SwapOutlined,
  SAML: SafetyCertificateOutlined,
  CAS: SafetyCertificateOutlined,
  LDAP: ApartmentOutlined,
};
