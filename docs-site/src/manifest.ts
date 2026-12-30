/**
 * 站点导航与站点级常量。
 *
 * `NAV` 是文档站目录的唯一真值：分组顺序、组内顺序、页面标题都在这里。
 * 正文文件放在仓库根 `docs/<group>/<slug>.md`，路径与路由一一对应；
 * 漏配的文件会被追加到「未归类」而不是静默丢失（见 `content.ts`）。
 *
 * 页面标题在这里定义而不是从 Markdown 的一级标题推导：侧边栏需要比正文标题更短的措辞，
 * 例如正文写「非人类身份（服务账号 / API 密钥 / Agent）」，目录只放「非人类身份」。
 */

export interface NavItem {
  /** 相对 `docs/` 的 Markdown 路径，不带扩展名，同时就是站点路由。 */
  path: string;
  title: string;
}

export interface NavGroup {
  key: string;
  title: string;
  items: NavItem[];
}

export const SITE = {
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

/** 顶栏导航：只放入口，目录细节交给侧边栏。 */
export const TOP_LINKS: { label: string; href: string; route?: string }[] = [
  { label: '首页', href: '#/', route: '' },
  { label: '文档', href: '#/start/overview', route: 'start/overview' },
  { label: '控制台', href: '#/console/shell', route: 'console/shell' },
  { label: '协议', href: '#/protocols/oidc', route: 'protocols/oidc' },
  { label: '部署', href: '#/deploy/compose', route: 'deploy/compose' },
];
