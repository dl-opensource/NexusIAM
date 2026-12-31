/**
 * 站点界面文案与语言档位。
 *
 * 只管「站点自己说的话」：顶栏、目录、搜索、页脚、翻页、提示块、首页文案。正文的语言
 * 由 `content.ts` 按路由取镜像文件（见该文件的 `en` 字段），不经过这里，两者刻意分开——
 * 界面可以整站切换，正文只能逐页翻译，混在一处就会假装「切了英文就全是英文」。
 *
 * 存储键 `nxi-docs-lang`：与控制台的 `nexusiam.locale` 分开。文档站与控制台可能同域部署，
 * 但两者的语言集合由不同主体决定（品牌配置限定控制台可选语言，文档站只有两种），
 * 共用一个键会让一处的选择把另一处带到不可用的取值上。
 *
 * 首访取 `navigator.language`：来读文档的英文用户不该先被塞一整页中文再自己找开关；
 * 但默认值仍是 `zh-CN`——非英文浏览器一律按中文处理，不做「猜三种语言」的扩展。
 */
import { useSyncExternalStore } from 'react';
import { pathLang, syncLangPath } from './router';
import type { GroupKey, TopKey } from './manifest';
import { SITE } from './manifest';

export type Lang = 'zh-CN' | 'en-US';

const KEY = 'nxi-docs-lang';
export const DEFAULT_LANG: Lang = 'zh-CN';
export const LANGS: readonly Lang[] = ['zh-CN', 'en-US'];

/** 语言用自己的名字自称：认不出 English 的人正是最需要切英文的用户（与控制台同一取向）。 */
export const LANG_NAMES: Record<Lang, string> = {
  'zh-CN': '简体中文',
  'en-US': 'English',
};

export interface FeatureCopy {
  icon: 'layers' | 'plug' | 'chain' | 'palette' | 'bot' | 'shield';
  title: string;
  body: string;
  points: string[];
}

export interface ShotCopy {
  title: string;
  body: string;
}

export interface StepCopy {
  icon: 'server' | 'gauge' | 'users';
  title: string;
  body: string;
}

export interface HomeCopy {
  eyebrow: string;
  /** 主标语按行给出，`grad` 段着色；拉丁字形同字号更宽，行数由语言自己定。 */
  titleLines: { text?: string; grad?: string }[];
  sub: string;
  ctaStart: string;
  ctaRepo: string;
  heroAlt: string;
  commandAria: string;
  commandCopy: string;
  commandCopied: string;
  stats: { value: string; label: string }[];
  coreKicker: string;
  coreTitle: string;
  coreDesc: string;
  features: FeatureCopy[];
  uiKicker: string;
  uiTitle: string;
  uiDescBefore: string;
  uiDescLink: string;
  uiDescAfter: string;
  /** 与 `Home.tsx` 的截图清单按下标一一对应，图片路径不翻。 */
  shots: ShotCopy[];
  protocols: [string, string, string][];
  protoKicker: string;
  protoTitle: string;
  protoDesc: string;
  protoHead: [string, string, string];
  protoMore: string;
  startKicker: string;
  startTitle: string;
  startDesc: string;
  steps: StepCopy[];
  startMoreCompose: string;
  startMoreConfig: string;
  noteKicker: string;
  noteTitle: string;
  noteBody1: string;
  noteBody2: string;
  noteSig: string;
}

export interface UIStrings {
  /** 供 `<html lang>` 与 og:locale 使用的取值。 */
  ogLocale: string;
  homeTitle: string;
  homeDescription: string;
  /** 文档页标题后缀：`<页面标题> · <siteTitle>`。 */
  siteTitle: string;
  top: {
    links: Record<TopKey, string>;
    openSidebar: string;
    search: string;
    github: string;
    demo: string;
    toLight: string;
    toDark: string;
    language: string;
  };
  sidebar: {
    groups: Record<GroupKey, string>;
    /** 该页暂无英文版本时挂在条目上的角标与说明。 */
    untranslatedTag: string;
    untranslatedTip: string;
  };
  toc: { title: string };
  search: {
    placeholder: string;
    aria: string;
    close: string;
    empty: string;
    noHit: (query: string) => string;
    select: string;
    open: string;
    dismiss: string;
    /** 底部提示：斜杠也能唤起搜索（与 App.tsx 的键盘监听同源）。 */
    slashHint: string;
  };
  doc: {
    crumbRoot: string;
    prev: string;
    next: string;
    edit: string;
    copy: string;
    copied: string;
    copyHint: string;
    anchorTo: (text: string) => string;
    callouts: Record<'note' | 'tip' | 'important' | 'warning' | 'caution', string>;
    /**
     * 回退提示：只在 `en-US` 档、且该页没有英文镜像时出现在正文顶部。中文档下正文本就是
     * 原文，没有需要解释的落差，因此中文取值是同一组字符串的对称保留；`count` 一行
     * 在两种档位下都会用在语言开关的悬停提示里。
     */
    notice: {
      title: string;
      body: string;
      count: (done: number, total: number) => string;
      toChinese: string;
      toTranslated: string;
    };
  };
  notFound: {
    title: string;
    emptyPath: string;
    bodyBefore: string;
    bodyMiddle: string;
    bodyAfter: string;
    bodyTail: string;
    link: string;
  };
  footer: {
    site: string;
    repo: string;
    issues: string;
    security: string;
    contribute: string;
  };
  home: HomeCopy;
}

export const UI: Record<Lang, UIStrings> = {
  'zh-CN': {
    ogLocale: 'zh_CN',
    homeTitle: `${SITE.name} 文档 · ${SITE.tagline}`,
    homeDescription:
      'NexusIAM 官方文档：产品概览、控制台导览、OIDC 与 SAML 接入、多租户、审计链、品牌化、部署与运维。',
    siteTitle: `${SITE.name} 文档`,
    top: {
      links: { home: '首页', docs: '文档', console: '控制台', protocols: '协议', deploy: '部署' },
      openSidebar: '打开目录',
      search: '搜索文档',
      github: 'GitHub 仓库',

      demo: '在线演示',       toLight: '切换到亮色',
      toDark: '切换到暗色',
      language: '语言',
    },
    sidebar: {
      groups: {
        start: '开始使用',
        console: '控制台导览',
        brand: '品牌与门户',
        protocols: '协议与接入',
        dev: '开发者',
        deploy: '部署与运维',
        security: '安全与合规',
        guide: '参与项目',
      },
      untranslatedTag: '中',
      untranslatedTip: '该页暂无英文版本，打开后显示中文原文',
    },
    toc: { title: '本页目录' },
    search: {
      placeholder: '按标题、小节或正文关键词检索',
      aria: '搜索文档',
      close: '关闭',
      empty: '输入关键词开始检索',
      noHit: (query) => `没有与「${query}」匹配的文档`,
      select: '选择',
      open: '打开',
      dismiss: '关闭',
      slashHint: '也能唤起搜索',
    },
    doc: {
      crumbRoot: '文档',
      prev: '上一页',
      next: '下一页',
      edit: '在 GitHub 上编辑本页',
      copy: '复制',
      copied: '已复制',
      copyHint: '已复制到剪贴板',
      anchorTo: (text) => `定位到「${text}」`,
      callouts: { note: '说明', tip: '建议', important: '注意', warning: '警告', caution: '风险' },
      notice: {
        title: '本文暂无英文版本',
        body: '这篇文档还没有英译，下面显示的是中文原文。',
        count: (done, total) => `全站 ${total} 页中已有 ${done} 页译为英文。`,
        toChinese: '切换为中文界面',
        toTranslated: '阅读已有英文版本',
      },
    },
    notFound: {
      title: '文档不存在',
      emptyPath: '（空）',
      bodyBefore: '路由 ',
      bodyMiddle: ' 没有对应的文档。从',
      bodyAfter: ' 开始，或使用 ',
      bodyTail: ' 搜索。',
      link: '产品概览',
    },
    footer: {
      site: `${SITE.name} 文档站`,
      repo: '源码仓库',
      issues: '问题反馈',
      security: '安全披露',
      contribute: '参与贡献',
    },
    home: {
      eyebrow: `${SITE.licence} · 单进程多租户 · 自托管`,
      titleLines: [{ text: '为应用、服务与智能体' }, { text: '提供', grad: '统一身份入口' }],
      sub:
        'NexusIAM 把登录、授权、目录、品牌与审计收在一处：向应用输出标准协议，向既有系统对接身份源，' +
        '并把每一次决策记录成可以事后验证的链条。部署在自己的服务器上，功能不设付费边界。',
      ctaStart: '开始使用',
      ctaRepo: '源码仓库',
      heroAlt: 'NexusIAM 控制台概览',
      commandAria: '复制安装命令',
      commandCopy: '复制',
      commandCopied: '已复制',
      stats: [
        { value: '4 类', label: '标准协议入口：OIDC · SAML 2.0 · CAS · SCIM 2.0' },
        { value: '13 种', label: '上游身份源适配器，覆盖企业目录与社交平台' },
        { value: '60 个', label: '控制台功能页，按 12 个职责域分组' },
        { value: '15 套', label: '内置主题预设，支持平台级自建主题' },
      ],
      coreKicker: '核心能力',
      coreTitle: '一个可部署单元，覆盖身份的完整生命周期',
      coreDesc:
        '协议接入、目录治理、策略决策、品牌呈现与审计取证属于同一套数据模型，不需要在多个系统之间同步身份。',
      features: [
        {
          icon: 'layers',
          title: '单进程多租户',
          body: '一套部署服务多个组织。租户各自持有品牌、登录页、口令策略、配额与签名密钥，协议端点与审计记录按租户隔离。',
          points: ['路径前缀与独立域名两种寻址', '平台级与租户级两级管理员', '隔离条件在查询层显式给出'],
        },
        {
          icon: 'plug',
          title: '协议完整，不是子集',
          body: '同一份身份数据向既有系统输出标准协议：应用侧支持 OIDC 与 SAML 2.0 双角色，遗留系统经 CAS 与协议转换接入。',
          points: ['授权码、设备码、令牌交换', 'SP 与 IdP 双向 SAML', 'SCIM 2.0 服务端与出站供给'],
        },
        {
          icon: 'chain',
          title: '可自证的审计链',
          body: '每一次认证与授权决策写入链式记录的审计事件，前序摘要参与本次计算。记录被改写或删除都可以在事后被检出。',
          points: ['链式摘要与验真入口', '登录、授权、管理操作同源记录', '决策日志与审计日志互证'],
        },
        {
          icon: 'palette',
          title: '品牌即配置',
          body: '登录页、控制台与邮件共用一套品牌契约。主色、圆角、语义色、背景与版式在控制台内调整并即时预览，发布、回滚留痕。',
          points: ['15 套预设覆盖四种质感取向', '令牌级自定义与主题库发布', '五种页面类型 × 四种登录版式'],
        },
        {
          icon: 'bot',
          title: '人类与非人类身份同栈',
          body: '服务账号、API 密钥与智能体身份在同一策略引擎下治理：委派有边界，调用有日志，权限可到期。',
          points: ['工具级权限委派', '临时权限与审批流', '访问审查与决策回放'],
        },
        {
          icon: 'shield',
          title: '全功能 Apache-2.0',
          body: '没有企业版开关，没有按人头解锁的功能。协议、租户、审计、品牌、同步与治理能力全部在主仓库内，构建产物即可用。',
          points: ['单一产物，无功能墙', '无外部 SaaS 依赖', '安全缺陷走公开披露流程'],
        },
      ],
      uiKicker: '界面',
      uiTitle: '管理员实际看到的界面',
      uiDescBefore: '以下截图取自本仓库构建的界面，控制台共 60 个功能页，逐页说明见',
      uiDescLink: '控制台导览',
      uiDescAfter: '。',
      shots: [
        { title: '概览', body: '租户维度的身份、会话、待办与告警在同一屏内收口。' },
        { title: '身份管理', body: '组织架构、用户、用户组与自定义属性；批量导入支持既有口令哈希。' },
        { title: '主题预设', body: '15 套预设按四种质感取向分组，缩略图由真实令牌渲染。' },
        { title: '应用接入', body: '应用与协议客户端同视图管理，模板覆盖常见产品形态。' },
        { title: '授权策略', body: '策略以可读结构表达条件与动作，命中结果可在决策日志中回放。' },
        { title: '审计日志', body: '按主体、资源、动作与时间窗口检索，记录携带链式摘要。' },
      ],
      protocols: [
        ['OIDC / OAuth 2.0', '授权码 · 刷新令牌轮换 · 设备码 · 令牌交换 · 发现与 JWKS', '已支持'],
        ['SAML 2.0', 'IdP 与 SP 双角色 · POST / Redirect 绑定 · AuthnRequest 签名 · 元数据', '已支持'],
        ['CAS', 'CAS 2.0 / 3.0 校验端点 · 服务注册', '已支持'],
        ['SCIM 2.0', 'Users / Groups 端点 · 分页', '已支持'],
        ['上游身份联邦', 'OIDC · SAML · CAS · 企业目录 · 社交平台 · JIT 建档与账号关联', '已支持'],
        ['动态注册（RFC 7591）', '—', '刻意不启用'],
        ['PAR · DPoP · JAR · CIBA', '—', '路线图'],
      ],
      protoKicker: '接入面',
      protoTitle: '协议与接入方式',
      protoDesc:
        '「刻意不启用」表示该能力在当前威胁模型下被主动排除，不是尚未实现；判断依据见安全模型一节。',
      protoHead: ['协议 / 接入面', '范围', '状态'],
      protoMore: '协议细节与端点清单',
      startKicker: '上手',
      startTitle: '从克隆到第一次登录',
      startDesc: '建表与基础数据在服务首次启动时自动完成，存量库按增量方式对齐，不需要手工执行 DDL。',
      steps: [
        {
          icon: 'server',
          title: '1. 准备依赖',
          body: 'JDK 21 与 Docker；MySQL 8.4 与 Redis 7.4 可由 compose 一并启动，也可指向已有实例。',
        },
        {
          icon: 'gauge',
          title: '2. 启动',
          body: '复制 deploy/.env.example 为 deploy/.env，填写标记为必须修改的四项，然后 docker compose up -d --build。',
        },
        {
          icon: 'users',
          title: '3. 登录并接管',
          body: '打开网关地址，以播种的管理员账号登录；首次登录要求修改口令，随后配置品牌与第一个应用。',
        },
      ],
      startMoreCompose: '完整部署说明',
      startMoreConfig: '配置项参考',
      noteKicker: '开发者寄语',
      noteTitle: '为什么把它完整开源',
      noteBody1:
        '身份层是所有系统的入口，也是最容易被拆成「基础版 + 企业版」的一层。我们把 NexusIAM 的全部能力放在' +
        ' Apache-2.0 下：协议、多租户、审计链、品牌化、目录同步与治理能力都在主仓库里，构建产物即完整功能。',
      noteBody2:
        '你可以读完整套源码，改任何一行，把它部署在内网的某台机器上，然后为自己的组织长期维护它。' +
        '我们只提一个要求：把它当作你在深夜被叫起来排查登录故障时，希望接手的那套系统来写——' +
        '报错要说清原因，配置要有默认值，行为要能被审计证明。',
      noteSig: '— NexusIAM 作者团队',
    },
  },

  'en-US': {
    ogLocale: 'en_US',
    homeTitle: `${SITE.name} Docs · Unified Identity and Access Management`,
    homeDescription:
      'Official NexusIAM documentation: product overview, console tour, OIDC and SAML integration, ' +
      'multi-tenancy, the audit chain, branding, deployment and operations.',
    siteTitle: `${SITE.name} Docs`,
    top: {
      links: { home: 'Home', docs: 'Docs', console: 'Console', protocols: 'Protocols', deploy: 'Deploy' },
      openSidebar: 'Open table of contents',
      search: 'Search the docs',
      github: 'GitHub repository',

      demo: 'Live demo',       toLight: 'Switch to light theme',
      toDark: 'Switch to dark theme',
      language: 'Language',
    },
    sidebar: {
      groups: {
        start: 'Getting started',
        console: 'Console tour',
        brand: 'Branding and portal',
        protocols: 'Protocols and access',
        dev: 'Developers',
        deploy: 'Deployment and operations',
        security: 'Security and compliance',
        guide: 'Contributing',
      },
      untranslatedTag: 'ZH',
      untranslatedTip: 'No English version yet — this page opens in Chinese',
    },
    toc: { title: 'On this page' },
    search: {
      placeholder: 'Search by title, section or body keyword',
      aria: 'Search the docs',
      close: 'Close',
      empty: 'Type a keyword to start searching',
      noHit: (query) => `No document matches “${query}”`,
      select: 'to select',
      open: 'to open',
      dismiss: 'to close',
      slashHint: 'also opens search',
    },
    doc: {
      crumbRoot: 'Docs',
      prev: 'Previous',
      next: 'Next',
      edit: 'Edit this page on GitHub',
      copy: 'Copy',
      copied: 'Copied',
      copyHint: 'Copied to the clipboard',
      anchorTo: (text) => `Jump to “${text}”`,
      callouts: { note: 'Note', tip: 'Recommendation', important: 'Important', warning: 'Warning', caution: 'Risk' },
      notice: {
        title: 'Not translated yet',
        body: 'This page has no English translation, so the original Chinese is shown below.',
        count: (done, total) => `${done} of ${total} pages are available in English.`,
        toChinese: 'Switch to the Chinese interface',
        toTranslated: 'Read the pages that are in English',
      },
    },
    notFound: {
      title: 'Document not found',
      emptyPath: '(empty)',
      bodyBefore: 'The route ',
      bodyMiddle: ' has no document. Start from the ',
      bodyAfter: ', or press ',
      bodyTail: ' to search.',
      link: 'product overview',
    },
    footer: {
      site: `${SITE.name} documentation`,
      repo: 'Source repository',
      issues: 'Report an issue',
      security: 'Security disclosure',
      contribute: 'Contributing',
    },
    home: {
      eyebrow: `${SITE.licence} · single-process multi-tenancy · self-hosted`,
      titleLines: [{ text: 'Unified identity for' }, { grad: 'apps, services and agents' }],
      sub:
        'NexusIAM puts sign-in, authorisation, the directory, branding and audit in one place: it speaks ' +
        'standard protocols to your applications, federates to the identity systems you already run, and ' +
        'records every decision as a chain that can be verified afterwards. Deploy it on your own servers, ' +
        'with no paid tier in front of any feature.',
      ctaStart: 'Get started',
      ctaRepo: 'Source repository',
      heroAlt: 'NexusIAM console dashboard',
      commandAria: 'Copy the install command',
      commandCopy: 'Copy',
      commandCopied: 'Copied',
      stats: [
        { value: '4', label: 'standard protocol entry points: OIDC · SAML 2.0 · CAS · SCIM 2.0' },
        { value: '13', label: 'upstream identity adapters, covering enterprise directories and social platforms' },
        { value: '60', label: 'console pages, grouped into 12 areas of responsibility' },
        { value: '15', label: 'built-in theme presets, plus platform-level custom themes' },
      ],
      coreKicker: 'Capabilities',
      coreTitle: 'One deployable unit covering the whole identity lifecycle',
      coreDesc:
        'Protocol access, directory governance, policy decisions, branding and audit forensics share a single ' +
        'data model, so identity never has to be synchronised between systems.',
      features: [
        {
          icon: 'layers',
          title: 'Single process, many tenants',
          body: 'One deployment serves many organisations. Each tenant holds its own branding, login pages, password policy, quota and signing keys, while protocol endpoints and audit records stay isolated per tenant.',
          points: ['Path prefix and custom domain addressing', 'Platform and tenant administrators, two levels', 'Isolation conditions stated explicitly in the query layer'],
        },
        {
          icon: 'plug',
          title: 'Full protocol coverage, not a subset',
          body: 'The same identity data speaks standard protocols to the systems around it: applications get OIDC and SAML 2.0 in both roles, and the legacy estate connects through CAS and the protocol bridges.',
          points: ['Authorization code, device flow, token exchange', 'SAML in both SP and IdP roles', 'SCIM 2.0 server and outbound provisioning'],
        },
        {
          icon: 'chain',
          title: 'An audit chain that can prove itself',
          body: 'Every authentication and authorisation decision is written as a chained audit event whose calculation includes the previous record. Modification or deletion anywhere in the chain is detectable afterwards.',
          points: ['Chained digest plus a verification endpoint', 'Sign-in, authorisation and administration share one record', 'Decision logs and audit logs corroborate each other'],
        },
        {
          icon: 'palette',
          title: 'Branding as configuration',
          body: 'Login pages, console and email share one branding contract. Accent colour, radius, semantic colours, background and layout are adjusted in the console with a live preview; publishing and rollback are recorded.',
          points: ['15 presets across four material directions', 'Token-level customisation and a theme library', 'Five page types × four login layouts'],
        },
        {
          icon: 'bot',
          title: 'Humans and non-humans in one model',
          body: 'Service accounts, API keys and agent identities are governed by the same policy engine: delegation has boundaries, every call is logged, and permissions can expire.',
          points: ['Tool-level delegation', 'Temporary permissions and approval flows', 'Access reviews and decision replay'],
        },
        {
          icon: 'shield',
          title: 'Fully open source under Apache-2.0',
          body: 'No enterprise flag, nothing gated behind a seat count. Protocols, tenancy, audit, branding, sync and governance all live in the main repository, and the build artifact is complete.',
          points: ['One artifact, no feature wall', 'No external SaaS dependency', 'Security defects follow a public disclosure process'],
        },
      ],
      uiKicker: 'Interface',
      uiTitle: 'The screens administrators actually use',
      uiDescBefore: 'These screenshots come from the interface built in this repository. The console has 60 pages; the page-by-page tour is in the ',
      uiDescLink: 'console tour',
      uiDescAfter: '.',
      shots: [
        { title: 'Dashboard', body: 'Identities, sessions, pending tasks and alerts for a tenant, closed in one screen.' },
        { title: 'Identity management', body: 'Organisations, users, groups and custom attributes; bulk import accepts existing password hashes.' },
        { title: 'Theme presets', body: '15 presets grouped into four material directions; the thumbnails render from the real tokens.' },
        { title: 'Application access', body: 'Applications and protocol clients in one view, with templates covering common product shapes.' },
        { title: 'Authorization policies', body: 'A policy states its conditions and actions in a readable form, and every match can be replayed in the decision log.' },
        { title: 'Audit log', body: 'Search by subject, resource, action and time window; each record carries its chained digest.' },
      ],
      protocols: [
        ['OIDC / OAuth 2.0', 'Authorization code · refresh token rotation · device flow · token exchange · discovery and JWKS', 'Supported'],
        ['SAML 2.0', 'IdP and SP roles · POST / Redirect bindings · signed AuthnRequest · metadata', 'Supported'],
        ['CAS', 'CAS 2.0 / 3.0 validation endpoints · service registration', 'Supported'],
        ['SCIM 2.0', 'Users / Groups endpoints · paging', 'Supported'],
        ['Upstream federation', 'OIDC · SAML · CAS · enterprise directories · social platforms · JIT provisioning and account linking', 'Supported'],
        ['Dynamic client registration (RFC 7591)', '—', 'Deliberately not enabled'],
        ['PAR · DPoP · JAR · CIBA', '—', 'Roadmap'],
      ],
      protoKicker: 'Access surfaces',
      protoTitle: 'Protocols and ways in',
      protoDesc:
        '“Deliberately not enabled” means the capability was excluded on purpose under the current threat model, not that it is missing; the reasoning is in the security model.',
      protoHead: ['Protocol / access surface', 'Scope', 'Status'],
      protoMore: 'Protocol details and endpoint list',
      startKicker: 'Getting started',
      startTitle: 'From clone to first sign-in',
      startDesc:
        'Schema creation and reference-data seeding run automatically on first boot; an existing database is ' +
        'reconciled additively, so no manual DDL is needed.',
      steps: [
        {
          icon: 'server',
          title: '1. Prepare the dependencies',
          body: 'JDK 21 and Docker; MySQL 8.4 and Redis 7.4 can be started by compose or pointed at instances you already run.',
        },
        {
          icon: 'gauge',
          title: '2. Start it',
          body: 'Copy deploy/.env.example to deploy/.env, change the four values marked as must-change, then run docker compose up -d --build.',
        },
        {
          icon: 'users',
          title: '3. Sign in and take over',
          body: 'Open the gateway address and sign in as the seeded administrator; the first sign-in forces a password change, after which you configure branding and your first application.',
        },
      ],
      startMoreCompose: 'Full deployment guide',
      startMoreConfig: 'Configuration reference',
      noteKicker: 'A note from the authors',
      noteTitle: 'Why it is open source in full',
      noteBody1:
        'The identity layer is the entry point of every system and the easiest one to split into a "basic" and ' +
        'an "enterprise" edition. We put all of NexusIAM under Apache-2.0: protocols, multi-tenancy, the audit ' +
        'chain, branding, directory sync and governance are all in the main repository, and the build artifact ' +
        'is the complete product.',
      noteBody2:
        'You can read the whole source tree, change any line, deploy it on a machine inside your network and ' +
        'maintain it for your organisation for as long as you need. We ask for one thing only: write it the way ' +
        'you would want to inherit it at 3 a.m. while debugging a sign-in outage — errors that name the cause, ' +
        'configuration that has a default, and behaviour that audit can prove.',
      noteSig: '— The NexusIAM authors',
    },
  },
};

/* ============================== 档位存取 ============================== */

function readStored(): Lang | null {
  try {
    const stored = window.localStorage.getItem(KEY);
    if (stored === 'zh-CN' || stored === 'en-US') return stored;
  } catch {
    /* 隐私模式下 localStorage 不可用，按系统语言判定本次会话 */
  }
  return null;
}

function fromNavigator(): Lang {
  const candidates = navigator.languages?.length ? navigator.languages : [navigator.language];
  for (const tag of candidates) {
    if (!tag) continue;
    if (tag.toLowerCase().startsWith('en')) return 'en-US';
    if (tag.toLowerCase().startsWith('zh')) return 'zh-CN';
  }
  return DEFAULT_LANG;
}

const listeners = new Set<() => void>();
let snapshot: Lang | undefined;

function currentLang(): Lang {
  // URL 优先：pathname 落在 `/en/` 下时本次强制英文，且刻意不写 `localStorage`——访问一次
  // 英文页不该把用户永久改成英文。只有 pathLang 返回 null（不在英文路径、或 legacy hash
  // 模式）时才回落到偏好与系统语言。
  const forced = pathLang();
  if (forced) return forced;
  snapshot ??= readStored() ?? fromNavigator();
  return snapshot;
}

function setMeta(selector: string, value: string): void {
  const el = document.head.querySelector<HTMLMetaElement>(selector);
  if (el) el.setAttribute('content', value);
}

/**
 * 把语言写到 `<html lang>`、标题与分享元信息上。
 *
 * 只更新已存在的标签，不新增：`index.html` 里 zh 版本是完整的，切换时逐项替换取值，
 * 因此首屏（脚本执行前）与切换后的 metadata 保持一致。
 */
export function applyLang(lang: Lang): void {
  const strings = UI[lang];
  document.documentElement.lang = lang;
  document.title = strings.homeTitle;
  setMeta('meta[name="description"]', strings.homeDescription);
  setMeta('meta[property="og:locale"]', strings.ogLocale);
  setMeta('meta[property="og:site_name"]', strings.siteTitle);
  setMeta('meta[property="og:title"]', strings.siteTitle);
  setMeta('meta[property="og:description"]', strings.homeDescription);
  setMeta('meta[name="twitter:title"]', strings.homeTitle);
  setMeta('meta[name="twitter:description"]', strings.homeDescription);
}

export function setLang(lang: Lang): void {
  if (currentLang() === lang) return;
  snapshot = lang;
  try {
    window.localStorage.setItem(KEY, lang);
  } catch {
    /* 存不下就算了，本次会话内仍然生效 */
  }
  // 应用内切换语言时同步改写 URL 的 `/en/` 前缀，保证任意时刻 URL 与内容同语言；
  // 真实路径模式下才改，legacy hash 模式内部自动跳过。先改 URL 再 applyLang，
  // 让 App.tsx 的标题/description effect 读到与正文一致的档位。
  syncLangPath(lang);
  applyLang(lang);
  for (const listener of listeners) listener();
}

export function toggleLang(): void {
  setLang(currentLang() === 'zh-CN' ? 'en-US' : 'zh-CN');
}

/** 标题里的文档页后缀跟着语言走，页面标题本身来自正文。 */
export function pageTitle(lang: Lang, docTitle?: string): string {
  const strings = UI[lang];
  return docTitle ? `${docTitle} · ${strings.siteTitle}` : strings.homeTitle;
}

export function useLang(): Lang {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    currentLang,
    () => DEFAULT_LANG,
  );
}

/**
 * 分组标题。
 *
 * 组件一律写 `UI[useLang()]` 而不是取「当前档位」：后者读的是模块里的隐式状态，
 * 看不出组件其实依赖它，档位切换时容易漏订阅。
 *
 * 「未归类」是 `content.ts` 给 manifest 漏配文件用的占位分组，语言表里没有它，
 * 因此退回 manifest 的中文组名而不是硬翻一个——漏配本身就是需要被看见的问题。
 */
export function groupLabel(lang: Lang, key: GroupKey | 'other', fallback: string): string {
  const groups: Partial<Record<GroupKey | 'other', string>> = UI[lang].sidebar.groups;
  return groups[key] ?? fallback;
}

applyLang(currentLang());
