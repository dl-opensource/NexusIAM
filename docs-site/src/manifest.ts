/**
 * 站点导航与站点级常量。
 *
 * `NAV` 是文档站目录的唯一真值：分组顺序、组内顺序、页面标题都在这里。
 * 正文文件放在仓库根 `docs/<group>/<slug>.md`，路径与路由一一对应；
 * 漏配的文件会被追加到「未归类」而不是静默丢失（见 `content.ts`）。
 *
 * 页面标题在这里定义而不是从 Markdown 的一级标题推导：侧边栏需要比正文标题更短的措辞，
 * 例如正文写「非人类身份（服务账号 / API 密钥 / Agent）」，目录只放「非人类身份」。
 * 英文版目录取英文镜像自己的标题（见 `content.ts` 的 `en` 字段）：没有译文的页面必须
 * 在目录里显示中文标题，否则目录会宣称自己是英文站点。
 *
 * 这里的 `title` 与 `TOP_LINKS` 是中文档位取值；界面其余文案（分组标题、顶栏标签）
 * 按 `GroupKey` / `TopKey` 穷举在 `i18n.ts`，漏配会编译失败。
 */

/**
 * 分组键的联合类型：`i18n.ts` 的分组标题表按它穷举，新增分组时漏配文案会直接编译失败，
 * 而不是在界面上退回中文标题。
 */
export type GroupKey =
  | 'start'
  | 'console'
  | 'brand'
  | 'protocols'
  | 'dev'
  | 'deploy'
  | 'security'
  | 'guide';

export interface NavItem {
  /** 相对 `docs/` 的 Markdown 路径，不带扩展名，同时就是站点路由。 */
  path: string;
  title: string;
}

export interface NavGroup {
  key: GroupKey;
  /** 中文标题：manifest 只描述结构，界面文案一律在 `i18n.ts`。此处保留一份是为了在
   *  语言表缺失时有可读的兜底，而不是让目录出现空白。 */
  title: string;
  items: NavItem[];
}

export const SITE = {
  /** 公开演示实例；账密是仓库内公开的约定值，不要在里面输入真实凭据，也不会自动清理。 */
  demo: 'https://demo.nxi.devloom.cn',
  name: 'NexusIAM',
  latinName: 'NexusIAM',
  tagline: '统一身份与访问管理',
  description:
    'NexusIAM 是面向人类、服务与智能体的开源身份与访问管理平台：单进程多租户，协议完整，审计可自证。',
  repo: 'https://github.com/dl-opensource/NexusIAM',
  docs: 'https://doc.nxi.devloom.cn',
  issues: 'https://github.com/dl-opensource/NexusIAM/issues',
  securityMail: 'opensource@devloom.cn',
  licence: 'Apache-2.0',
} as const;

export const NAV: NavGroup[] = [
  {
    key: 'start',
    title: '开始使用',
    items: [
      { path: 'start/overview', title: '产品概览' },
      { path: 'start/quickstart', title: '快速开始' },
      { path: 'start/concepts', title: '核心概念' },
      { path: 'start/architecture', title: '系统架构' },
    ],
  },
  {
    key: 'console',
    title: '控制台导览',
    items: [
      { path: 'console/shell', title: '控制台外壳' },
      { path: 'console/identity', title: '身份管理' },
      { path: 'console/sync', title: '身份同步' },
      { path: 'console/sso', title: '应用与单点登录' },
      { path: 'console/authz', title: '授权与策略' },
      { path: 'console/security', title: '认证安全' },
      { path: 'console/analytics', title: '行为分析' },
      { path: 'console/nhi', title: '非人类身份' },
      { path: 'console/governance', title: '治理与合规' },
      { path: 'console/audit', title: '审计日志' },
      { path: 'console/notify', title: '通知与集成' },
      { path: 'console/platform', title: '平台设置' },
    ],
  },
  {
    key: 'brand',
    title: '品牌与门户',
    items: [
      { path: 'brand/configuration', title: '品牌配置' },
      { path: 'brand/theming', title: '主题与设计令牌' },
      { path: 'brand/login-pages', title: '登录页定制' },
      { path: 'brand/portal', title: '用户门户' },
    ],
  },
  {
    key: 'protocols',
    title: '协议与接入',
    items: [
      { path: 'protocols/oidc', title: 'OIDC 与 OAuth 2.0' },
      { path: 'protocols/saml', title: 'SAML 2.0' },
      { path: 'protocols/cas-scim', title: 'CAS 与 SCIM 2.0' },
      { path: 'protocols/federation', title: '上游身份联邦' },
      { path: 'protocols/provisioning', title: '目录同步与供给' },
      { path: 'protocols/bridge', title: '协议转换与反向代理' },
    ],
  },
  {
    key: 'dev',
    title: '开发者',
    items: [
      { path: 'dev/open-api', title: '开放 API' },
      { path: 'dev/nhi-identity', title: '服务账号与 Agent 身份' },
      { path: 'dev/forward-auth', title: 'Forward Auth 网关接入' },
      { path: 'dev/sdk', title: 'Java SDK' },
    ],
  },
  {
    key: 'deploy',
    title: '部署与运维',
    items: [
      { path: 'deploy/install-script', title: '脚本部署' },
      { path: 'deploy/compose', title: 'Docker Compose 部署' },
      { path: 'deploy/kubernetes', title: 'Kubernetes 部署' },
      { path: 'deploy/configuration', title: '配置项参考' },
      { path: 'deploy/reverse-proxy', title: '反向代理与 TLS' },
      { path: 'deploy/backup-upgrade', title: '备份、升级与回滚' },
      { path: 'deploy/troubleshooting', title: '故障排查' },
    ],
  },
  {
    key: 'security',
    title: '安全与合规',
    items: [
      { path: 'security/model', title: '安全模型' },
      { path: 'security/audit-chain', title: '审计链与取证' },
      { path: 'security/hardening', title: '生产加固清单' },
    ],
  },
  {
    key: 'guide',
    title: '参与项目',
    items: [
      { path: 'guide/development', title: '源码构建与本地开发' },
      { path: 'guide/contributing', title: '贡献流程' },
    ],
  },
];

/** 顶栏导航键，同样由 `i18n.ts` 出文案。 */
export type TopKey = 'home' | 'docs' | 'console' | 'protocols' | 'deploy';

/** 顶栏导航：只放入口，目录细节交给侧边栏。 */
export const TOP_LINKS: { key: TopKey; href: string; route?: string }[] = [
  { key: 'home', href: '#/', route: '' },
  { key: 'docs', href: '#/start/overview', route: 'start/overview' },
  { key: 'console', href: '#/console/shell', route: 'console/shell' },
  { key: 'protocols', href: '#/protocols/oidc', route: 'protocols/oidc' },
  { key: 'deploy', href: '#/deploy/compose', route: 'deploy/compose' },
];
