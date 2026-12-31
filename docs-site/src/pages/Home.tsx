/**
 * 文档站首页。
 *
 * 首页承担产品主站的角色：一屏说清定位，随后是能力、界面证据、协议面与上手路径。
 * 所有数字与协议结论都来自代码核对，宁可少写也不写没有实现的能力；
 * 刻意不实现的功能（动态注册、JWT 直接签发后的吊销等）在协议面里明确标注。
 */
import { useEffect, useRef, useState } from 'react';
import { docImage } from '../assets';
import { SITE } from '../manifest';
import { useReveal } from '../motion';
import {
  ArrowRight,
  Bot,
  Chain,
  Check,
  Copy,
  External,
  Gauge,
  Layers,
  Palette,
  Plug,
  Server,
  Shield,
  Users,
} from '../components/Icons';

const STATS = [
  { value: '4 类', label: '标准协议入口：OIDC · SAML 2.0 · CAS · SCIM 2.0' },
  { value: '13 种', label: '上游身份源适配器，覆盖企业目录与社交平台' },
  { value: '60 个', label: '控制台功能页，按 12 个职责域分组' },
  { value: '15 套', label: '内置主题预设，支持平台级自建主题' },
];

const FEATURES = [
  {
    icon: Layers,
    title: '单进程多租户',
    body: '一套部署服务多个组织。租户各自持有品牌、登录页、口令策略、配额与签名密钥，协议端点与审计记录按租户隔离。',
    points: ['路径前缀与独立域名两种寻址', '平台级与租户级两级管理员', '隔离条件在查询层显式给出'],
  },
  {
    icon: Plug,
    title: '协议完整，不是子集',
    body: '同一份身份数据向既有系统输出标准协议：应用侧支持 OIDC 与 SAML 2.0 双角色，遗留系统经 CAS 与协议转换接入。',
    points: ['授权码、设备码、令牌交换', 'SP 与 IdP 双向 SAML', 'SCIM 2.0 服务端与出站供给'],
  },
  {
    icon: Chain,
    title: '可自证的审计链',
    body: '每一次认证与授权决策写入链式记录的审计事件，前序摘要参与本次计算。记录被改写或删除都可以在事后被检出。',
    points: ['链式摘要与验真入口', '登录、授权、管理操作同源记录', '决策日志与审计日志互证'],
  },
  {
    icon: Palette,
    title: '品牌即配置',
    body: '登录页、控制台与邮件共用一套品牌契约。主色、圆角、语义色、背景与版式在控制台内调整并即时预览，发布、回滚留痕。',
    points: ['15 套预设覆盖四种质感取向', '令牌级自定义与主题库发布', '五种页面类型 × 四种登录版式'],
  },
  {
    icon: Bot,
    title: '人类与非人类身份同栈',
    body: '服务账号、API 密钥与智能体身份在同一策略引擎下治理：委派有边界，调用有日志，权限可到期。',
    points: ['工具级权限委派', '临时权限与审批流', '访问审查与决策回放'],
  },
  {
    icon: Shield,
    title: '全功能 Apache-2.0',
    body: '没有企业版开关，没有按人头解锁的功能。协议、租户、审计、品牌、同步与治理能力全部在主仓库内，构建产物即可用。',
    points: ['单一产物，无功能墙', '无外部 SaaS 依赖', '安全缺陷走公开披露流程'],
  },
];

const SHOTS = [
  { src: 'img/console-dashboard.png', title: '概览', body: '租户维度的身份、会话、待办与告警在同一屏内收口。' },
  { src: 'img/console-users.png', title: '身份管理', body: '组织架构、用户、用户组与自定义属性；批量导入支持既有口令哈希。' },
  { src: 'img/console-themes.png', title: '主题预设', body: '15 套预设按四种质感取向分组，缩略图由真实令牌渲染。' },
  { src: 'img/console-apps.png', title: '应用接入', body: '应用与协议客户端同视图管理，模板覆盖常见产品形态。' },
  { src: 'img/console-policies.png', title: '授权策略', body: '策略以可读结构表达条件与动作，命中结果可在决策日志中回放。' },
  { src: 'img/console-audit.png', title: '审计日志', body: '按主体、资源、动作与时间窗口检索，记录携带链式摘要。' },
];

const PROTOCOLS = [
  ['OIDC / OAuth 2.0', '授权码 · 刷新令牌轮换 · 设备码 · 令牌交换 · 发现与 JWKS', '已支持'],
  ['SAML 2.0', 'IdP 与 SP 双角色 · POST / Redirect 绑定 · AuthnRequest 签名 · 元数据', '已支持'],
  ['CAS', 'CAS 2.0 / 3.0 校验端点 · 服务注册', '已支持'],
  ['SCIM 2.0', 'Users / Groups 端点 · 分页', '已支持'],
  ['上游身份联邦', 'OIDC · SAML · CAS · 企业目录 · 社交平台 · JIT 建档与账号关联', '已支持'],
  ['动态注册（RFC 7591）', '—', '刻意不启用'],
  ['PAR · DPoP · JAR · CIBA', '—', '路线图'],
];

export function Home() {
  const root = useRef<HTMLDivElement>(null);
  useReveal(root);

  return (
    <div className="home" ref={root}>
      <section className="hero">
        <div className="hero-inner">
          {/* 入场节拍由 styles.css 的 nth-child 给出，这里只挂 .rise */}
          <div className="hero-copy">
            <span className="hero-eyebrow rise">
              <i />
              {SITE.licence} · 单进程多租户 · 自托管
            </span>
            <h1 className="rise">
              为应用、服务与智能体
              <br />
              提供<span className="grad">统一身份入口</span>
            </h1>
            <p className="hero-sub rise">
              NexusIAM 把登录、授权、目录、品牌与审计收在一处：向应用输出标准协议，向既有系统对接身份源，
              并把每一次决策记录成可以事后验证的链条。部署在自己的服务器上，功能不设付费边界。
            </p>
            <div className="hero-actions rise">
              <a className="btn btn-primary" href="#/start/quickstart">
                开始使用 <ArrowRight size={16} />
              </a>
              <a className="btn btn-ghost" href={SITE.repo} target="_blank" rel="noopener noreferrer">
                <External size={15} /> 源码仓库
              </a>
            </div>
            <HeroCommand />
          </div>
          <figure className="hero-figure rise">
            <img src={docImage('docs/img/console-dashboard.png')} alt="NexusIAM 控制台概览" width={1280} height={800} />
          </figure>
        </div>
      </section>

      <section className="home-section">
        <div className="stat-row" data-reveal>
          {STATS.map((stat) => (
            <div className="stat" key={stat.label}>
              <b>{stat.value}</b>
              <span>{stat.label}</span>
            </div>
          ))}
        </div>

        <div className="section-head" data-reveal>
          <div className="section-kicker">核心能力</div>
          <h2>一个可部署单元，覆盖身份的完整生命周期</h2>
          <p>协议接入、目录治理、策略决策、品牌呈现与审计取证属于同一套数据模型，不需要在多个系统之间同步身份。</p>
        </div>

        <div className="feature-grid reveal-row">
          {FEATURES.map((feature) => {
            const Icon = feature.icon;
            return (
              <article className="feature-card" key={feature.title} data-reveal>
                <span className="feature-icon">
                  <Icon size={19} />
                </span>
                <h3>{feature.title}</h3>
                <p>{feature.body}</p>
                <ul>
                  {feature.points.map((point) => (
                    <li key={point}>{point}</li>
                  ))}
                </ul>
              </article>
            );
          })}
        </div>
      </section>

      <section className="home-section">
        <div className="section-head" data-reveal>
          <div className="section-kicker">界面</div>
          <h2>管理员实际看到的界面</h2>
          <p>
            以下截图取自本仓库构建的界面，控制台共 60 个功能页，逐页说明见
            <a href="#/console/shell"> 控制台导览</a>。
          </p>
        </div>
        <div className="shot-grid reveal-row">
          {SHOTS.map((shot) => (
            <figure className="shot" key={shot.title} data-reveal>
              <img src={docImage(`docs/${shot.src}`)} alt={shot.title} width={960} height={600} loading="lazy" />
              <figcaption>
                <b>{shot.title}</b>
                {shot.body}
              </figcaption>
            </figure>
          ))}
        </div>
      </section>

      <section className="home-section">
        <div className="section-head" data-reveal>
          <div className="section-kicker">接入面</div>
          <h2>协议与接入方式</h2>
          <p>「刻意不启用」表示该能力在当前威胁模型下被主动排除，不是尚未实现；判断依据见安全模型一节。</p>
        </div>
        <div className="table-wrap" data-reveal>
          <table className="proto-table">
            <thead>
              <tr>
                <th>协议 / 接入面</th>
                <th>范围</th>
                <th>状态</th>
              </tr>
            </thead>
            <tbody>
              {PROTOCOLS.map((row) => (
                <tr key={row[0]}>
                  <td>
                    <strong>{row[0]}</strong>
                  </td>
                  <td>{row[1]}</td>
                  <td>{row[2]}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="section-more">
          <a href="#/protocols/oidc">
            协议细节与端点清单 <ArrowRight size={14} />
          </a>
        </p>
      </section>

      <section className="home-section">
        <div className="section-head" data-reveal>
          <div className="section-kicker">上手</div>
          <h2>从克隆到第一次登录</h2>
          <p>建表与基础数据在服务首次启动时自动完成，存量库按增量方式对齐，不需要手工执行 DDL。</p>
        </div>
        <div className="feature-grid reveal-row">
          {[
            { icon: Server, title: '1. 准备依赖', body: 'JDK 21 与 Docker；MySQL 8.4 与 Redis 7.4 可由 compose 一并启动，也可指向已有实例。' },
            { icon: Gauge, title: '2. 启动', body: '复制 deploy/.env.example 为 deploy/.env，填写标记为必须修改的四项，然后 docker compose up -d --build。' },
            { icon: Users, title: '3. 登录并接管', body: '打开网关地址，以播种的管理员账号登录；首次登录要求修改口令，随后配置品牌与第一个应用。' },
          ].map((step) => {
            const Icon = step.icon;
            return (
              <article className="feature-card" key={step.title} data-reveal>
                <span className="feature-icon">
                  <Icon size={19} />
                </span>
                <h3>{step.title}</h3>
                <p>{step.body}</p>
              </article>
            );
          })}
        </div>
        <p className="section-more">
          <a href="#/deploy/compose">
            完整部署说明 <ArrowRight size={14} />
          </a>
          <span className="sep"> · </span>
          <a href="#/deploy/configuration">
            配置项参考 <ArrowRight size={14} />
          </a>
        </p>
      </section>

      <section className="home-section">
        <div className="section-head" data-reveal>
          <div className="section-kicker">开发者寄语</div>
          <h2>为什么把它完整开源</h2>
        </div>
        <div className="note-box" data-reveal>
          <p>
            身份层是所有系统的入口，也是最容易被拆成「基础版 + 企业版」的一层。我们把 NexusIAM 的全部能力放在
            Apache-2.0 下：协议、多租户、审计链、品牌化、目录同步与治理能力都在主仓库里，构建产物即完整功能。
          </p>
          <p>
            你可以读完整套源码，改任何一行，把它部署在内网的某台机器上，然后为自己的组织长期维护它。
            我们只提一个要求：把它当作你在深夜被叫起来排查登录故障时，希望接手的那套系统来写——
            报错要说清原因，配置要有默认值，行为要能被审计证明。
          </p>
          <p className="sig">— NexusIAM 作者团队</p>
        </div>
      </section>
    </div>
  );
}

const INSTALL_COMMAND = `git clone ${SITE.repo}.git && cd NexusIAM/deploy && docker compose up -d --build`;

/** 复制成功的着色停留时长，与 styles.css 的 --dur-* 无关，是给用户读完一眼的时间。 */
const COPIED_HOLD = 1800;

function HeroCommand() {
  const [copied, setCopied] = useState(false);
  const [atEnd, setAtEnd] = useState(true);
  const scroller = useRef<HTMLElement>(null);

  // 没有溢出时 scrollWidth === clientWidth，渐隐直接保持隐藏，不会凭空出现一条灰边。
  const sync = () => {
    const el = scroller.current;
    if (!el) return;
    setAtEnd(el.scrollLeft + el.clientWidth >= el.scrollWidth - 2);
  };

  useEffect(() => {
    sync();
    window.addEventListener('resize', sync);
    return () => window.removeEventListener('resize', sync);
  }, []);

  const copy = () => {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(INSTALL_COMMAND).then(
      () => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), COPIED_HOLD);
      },
      () => undefined,
    );
  };

  return (
    <div className="hero-cmd rise" data-copied={copied} data-at-end={atEnd}>
      <div className="hero-cmd-scroll">
        <code ref={scroller} onScroll={sync}>
          {INSTALL_COMMAND}
        </code>
        <span className="hero-cmd-fade" aria-hidden="true" />
      </div>
      <button type="button" aria-label="复制安装命令" title={copied ? '已复制' : '复制'} onClick={copy}>
        {copied ? <Check size={14} /> : <Copy size={14} />}
      </button>
    </div>
  );
}
