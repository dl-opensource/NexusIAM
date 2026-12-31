/**
 * 文档站首页。
 *
 * 首页承担产品主站的角色：一屏说清定位，随后是能力、界面证据、协议面与上手路径。
 * 所有数字与协议结论都来自代码核对，宁可少写也不写没有实现的能力；
 * 刻意不实现的功能（动态注册、JWT 直接签发后的吊销等）在协议面里明确标注。
 *
 * 文案整份来自 `i18n.ts`：首页没有对应的 Markdown 镜像，它是界面而不是正文，
 * 因此两档都在语言表里穷举，缺译直接编译失败，不会出现「英文首页夹中文小节」。
 * 图片路径、协议名与命令行是事实，不随档位变化，留在本文件。
 */
import { Fragment, useEffect, useRef, useState } from 'react';
import type { ComponentType } from 'react';
import { docImage } from '../assets';
import { SITE } from '../manifest';
import { UI, useLang, type FeatureCopy, type StepCopy } from '../i18n';
import { routeHref } from '../router';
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

type Icon = ComponentType<{ size?: number }>;

const FEATURE_ICONS: Record<FeatureCopy['icon'], Icon> = {
  layers: Layers,
  plug: Plug,
  chain: Chain,
  palette: Palette,
  bot: Bot,
  shield: Shield,
};

const STEP_ICONS: Record<StepCopy['icon'], Icon> = {
  server: Server,
  gauge: Gauge,
  users: Users,
};

/** 截图与仓库内文件名按下标对应；标题与说明在语言表里。 */
const SHOTS = [
  'img/console-dashboard.png',
  'img/console-users.png',
  'img/console-themes.png',
  'img/console-apps.png',
  'img/console-policies.png',
  'img/console-audit.png',
];

export function Home() {
  const lang = useLang();
  const copy = UI[lang].home;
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
              {copy.eyebrow}
            </span>
            <h1 className="rise">
              {copy.titleLines.map((line, i) => (
                <Fragment key={i}>
                  {i > 0 ? <br /> : null}
                  {line.text}
                  {line.grad ? <span className="grad">{line.grad}</span> : null}
                </Fragment>
              ))}
            </h1>
            <p className="hero-sub rise">{copy.sub}</p>
            <div className="hero-actions rise">
              <a className="btn btn-primary" href={routeHref('start/quickstart')}>
                {copy.ctaStart} <ArrowRight size={16} />
              </a>
              <a className="btn btn-ghost" href={SITE.repo} target="_blank" rel="noopener noreferrer">
                <External size={15} /> {copy.ctaRepo}
              </a>
            </div>
            <HeroCommand />
          </div>
          <figure className="hero-figure rise">
            <img src={docImage('docs/img/console-dashboard.png')} alt={copy.heroAlt} width={1280} height={800} />
          </figure>
        </div>
      </section>

      <section className="home-section">
        <div className="stat-row" data-reveal>
          {copy.stats.map((stat) => (
            <div className="stat" key={stat.label}>
              <b>{stat.value}</b>
              <span>{stat.label}</span>
            </div>
          ))}
        </div>

        <div className="section-head" data-reveal>
          <div className="section-kicker">{copy.coreKicker}</div>
          <h2>{copy.coreTitle}</h2>
          <p>{copy.coreDesc}</p>
        </div>

        <div className="feature-grid reveal-row">
          {copy.features.map((feature) => {
            const Icon = FEATURE_ICONS[feature.icon];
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
          <div className="section-kicker">{copy.uiKicker}</div>
          <h2>{copy.uiTitle}</h2>
          <p>
            {copy.uiDescBefore}
            <a href={routeHref('console/shell')}> {copy.uiDescLink}</a>
            {copy.uiDescAfter}
          </p>
        </div>
        <div className="shot-grid reveal-row">
          {copy.shots.map((shot, i) => (
            <figure className="shot" key={shot.title} data-reveal>
              <img src={docImage(`docs/${SHOTS[i]}`)} alt={shot.title} width={960} height={600} loading="lazy" />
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
          <div className="section-kicker">{copy.protoKicker}</div>
          <h2>{copy.protoTitle}</h2>
          <p>{copy.protoDesc}</p>
        </div>
        <div className="table-wrap" data-reveal>
          <table className="proto-table">
            <thead>
              <tr>
                {copy.protoHead.map((head) => (
                  <th key={head}>{head}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {copy.protocols.map((row) => (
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
          <a href={routeHref('protocols/oidc')}>
            {copy.protoMore} <ArrowRight size={14} />
          </a>
        </p>
      </section>

      <section className="home-section">
        <div className="section-head" data-reveal>
          <div className="section-kicker">{copy.startKicker}</div>
          <h2>{copy.startTitle}</h2>
          <p>{copy.startDesc}</p>
        </div>
        <div className="feature-grid reveal-row">
          {copy.steps.map((step) => {
            const Icon = STEP_ICONS[step.icon];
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
          <a href={routeHref('deploy/compose')}>
            {copy.startMoreCompose} <ArrowRight size={14} />
          </a>
          <span className="sep"> · </span>
          <a href={routeHref('deploy/configuration')}>
            {copy.startMoreConfig} <ArrowRight size={14} />
          </a>
        </p>
      </section>

      <section className="home-section">
        <div className="section-head" data-reveal>
          <div className="section-kicker">{copy.noteKicker}</div>
          <h2>{copy.noteTitle}</h2>
        </div>
        <div className="note-box" data-reveal>
          <p>{copy.noteBody1}</p>
          <p>{copy.noteBody2}</p>
          <p className="sig">{copy.noteSig}</p>
        </div>
      </section>
    </div>
  );
}

const INSTALL_COMMAND = `git clone ${SITE.repo}.git && cd NexusIAM/deploy && docker compose up -d --build`;

/** 复制成功的着色停留时长，与 styles.css 的 --dur-* 无关，是给用户读完一眼的时间。 */
const COPIED_HOLD = 1800;

function HeroCommand() {
  const ui = UI[useLang()];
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
      <button
        type="button"
        aria-label={ui.home.commandAria}
        title={copied ? ui.home.commandCopied : ui.home.commandCopy}
        onClick={copy}
      >
        {copied ? <Check size={14} /> : <Copy size={14} />}
      </button>
    </div>
  );
}
