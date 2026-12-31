/**
 * 站点框架：顶栏、侧边目录、页内目录、页脚。
 *
 * 侧边目录在 1023px 以下变成抽屉，页内目录在 1439px 以下隐藏——
 * 断点取值与 `styles.css` 的媒体查询一一对应，改一处要同时改另一处。
 *
 * 措辞一律来自 `i18n.ts`。目录条目的标题却来自 `content.ts`：某一页有没有英文译文是
 * 内容事实，不是界面文案。没有译文的条目在英文档下照旧显示中文标题并挂角标，
 * 目录不会把一篇中文正文包装成英文页面。
 */
import { useEffect, useState } from 'react';
import { findPage, PAGE_COUNT, titleOf, TRANSLATED_COUNT } from '../content';
import { NAV, SITE, TOP_LINKS } from '../manifest';
import { groupLabel, LANGS, LANG_NAMES, setLang, UI, useLang } from '../i18n';
import { routeHref } from '../router';
import { applyMode, currentMode, toggleMode } from '../theme';
import { Chevron, Github, Mark, Menu, Moon, SearchIcon, Sun, External } from './Icons';

applyMode(currentMode());

const COLLAPSE_KEY = 'nxi-docs-nav-collapsed';

/**
 * 搜索快捷键徽标按平台显示：macOS 是 ⌘K，其他平台是 Ctrl K。
 * App.tsx 里 ctrl/meta+K 都能唤起，徽标只标本机最顺手的那一个；
 * 窄屏下徽标随搜索框文字一起隐藏，靠 title 提示（见 Header）。
 */
const IS_MAC = /Mac|iPhone|iPad/.test(navigator.platform);
const SEARCH_SHORTCUT = IS_MAC ? '⌘K' : 'Ctrl K';

function readCollapsed(): string[] {
  try {
    const raw = window.localStorage.getItem(COLLAPSE_KEY);
    return raw ? (JSON.parse(raw) as string[]) : [];
  } catch {
    return [];
  }
}

/**
 * 语言开关。
 *
 * 两个档位各自显示自己的名字（`中` / `EN`），不给当前档位加译名：需要切换语言的人
 * 未必认得另一种语言的拉丁字母自称。悬停提示带已翻译页数，进度在切换前就可见，
 * 不至于切过去才发现目录里半数还是中文。
 */
export function LangSwitch() {
  const lang = useLang();
  const ui = UI[lang];
  const progress = ui.doc.notice.count(TRANSLATED_COUNT, PAGE_COUNT);

  return (
    <div className="lang-switch" role="group" aria-label={ui.top.language}>
      {LANGS.map((code) => (
        <button
          key={code}
          className="lang-opt"
          type="button"
          data-active={code === lang}
          aria-pressed={code === lang}
          title={code === 'en-US' ? `${LANG_NAMES[code]} · ${progress}` : LANG_NAMES[code]}
          onClick={() => setLang(code)}
        >
          {code === 'zh-CN' ? '中' : 'EN'}
        </button>
      ))}
    </div>
  );
}

export function Header({
  route,
  onOpenSearch,
  onToggleSidebar,
}: {
  route: string;
  onOpenSearch: () => void;
  onToggleSidebar: () => void;
}) {
  const lang = useLang();
  const ui = UI[lang];
  const [dark, setDark] = useState(() => document.documentElement.dataset.theme === 'dark');

  return (
    <header className="topbar">
      <button className="icon-btn menu-btn" type="button" onClick={onToggleSidebar} aria-label={ui.top.openSidebar}>
        <Menu size={19} />
      </button>

      <a className="brand-link" href={routeHref('')}>
        <Mark size={26} />
        <span className="brand-text">
          Nexus<em>IAM</em>
        </span>
      </a>

      <nav className="topbar-nav">
        {TOP_LINKS.map((link) => (
          <a
            key={link.key}
            href={routeHref(link.route)}
            aria-current={link.route === route ? 'page' : undefined}
          >
            {ui.top.links[link.key]}
          </a>
        ))}
      </nav>

      <span className="topbar-spacer" />

      <button
        className="search-trigger"
        type="button"
        onClick={onOpenSearch}
        aria-label={`${ui.top.search} (${SEARCH_SHORTCUT})`}
        title={`${ui.top.search} (${SEARCH_SHORTCUT} / /)`}
      >
        <SearchIcon size={15} />
        <span>{ui.top.search}</span>
        <span className="kbd">{SEARCH_SHORTCUT}</span>
      </button>

      <LangSwitch />

      <a
        className="icon-btn"
        href={SITE.demo}
        target="_blank"
        rel="noopener noreferrer"
        aria-label={ui.top.demo}
        title={ui.top.demo}
      >
        <External size={19} />
      </a>

      <a
        className="icon-btn"
        href={SITE.repo}
        target="_blank"
        rel="noopener noreferrer"
        aria-label={ui.top.github}
        title="GitHub"
      >
        <Github size={19} />
      </a>

      <button
        className="icon-btn theme-toggle"
        type="button"
        aria-label={dark ? ui.top.toLight : ui.top.toDark}
        onClick={() => setDark(toggleMode() === 'dark')}
      >
        {dark ? <Sun size={18} /> : <Moon size={18} />}
      </button>
    </header>
  );
}

export function Sidebar({
  route,
  open,
  onNavigate,
}: {
  route: string;
  open: boolean;
  onNavigate: () => void;
}) {
  const lang = useLang();
  const ui = UI[lang];
  const [collapsed, setCollapsed] = useState<string[]>(readCollapsed);
  const activeGroup = NAV.find((group) => group.items.some((item) => item.path === route))?.key;

  useEffect(() => {
    try {
      window.localStorage.setItem(COLLAPSE_KEY, JSON.stringify(collapsed));
    } catch {
      /* 忽略 */
    }
  }, [collapsed]);

  return (
    <aside className="sidebar" data-open={open}>
      {NAV.map((group) => {
        const isCollapsed = collapsed.includes(group.key) && group.key !== activeGroup;
        return (
          <div className="nav-group" key={group.key} data-collapsed={isCollapsed}>
            <button
              className="nav-group-head"
              type="button"
              onClick={() =>
                setCollapsed((prev) =>
                  prev.includes(group.key) ? prev.filter((k) => k !== group.key) : [...prev, group.key],
                )
              }
            >
              <span>{groupLabel(lang, group.key, group.title)}</span>
              <Chevron size={14} className="chevron" />
            </button>
            <div className="nav-items">
              {group.items.map((item) => {
                const page = findPage(item.path);
                // 没有英文镜像的页面在英文档下保留中文标题：目录说的是这一页实际会显示什么。
                const untranslated = lang === 'en-US' && !page?.en;
                return (
                  <a
                    key={item.path}
                    className="nav-item"
                    href={routeHref(item.path)}
                    aria-current={item.path === route ? 'page' : undefined}
                    onClick={onNavigate}
                  >
                    {page ? titleOf(page, lang) : item.title}
                    {untranslated ? (
                      <span className="lang-tag" title={ui.sidebar.untranslatedTip}>
                        {ui.sidebar.untranslatedTag}
                      </span>
                    ) : null}
                  </a>
                );
              })}
            </div>
          </div>
        );
      })}
    </aside>
  );
}

export function Toc({
  items,
  active,
  route,
}: {
  items: { id: string; level: number; text: string }[];
  active: string;
  /** 当前页路由，由 `App` 传入：锚点链接要从真实路由出发，不能从 `location.hash` 反推。 */
  route: string;
}) {
  const ui = UI[useLang()];
  if (items.length === 0) return null;

  return (
    <aside className="toc">
      <div className="toc-title">{ui.toc.title}</div>
      {items.map((item) => (
        <a
          key={item.id}
          href={routeHref(route, item.id)}
          data-level={item.level}
          data-active={item.id === active}
        >
          {item.text}
        </a>
      ))}
    </aside>
  );
}

export function Scrim({ open, onClose }: { open: boolean; onClose: () => void }) {
  return <div className="scrim" data-open={open} onClick={onClose} />;
}

export function SiteFooter() {
  const ui = UI[useLang()];
  return (
    <footer className="site-footer">
      <div className="site-footer-inner">
        <span>
          {ui.footer.site} · {SITE.licence}
        </span>
        <nav>
          <a href={SITE.repo} target="_blank" rel="noopener noreferrer">
            {ui.footer.repo}
          </a>
          <a href={SITE.issues} target="_blank" rel="noopener noreferrer">
            {ui.footer.issues}
          </a>
          <a href={`mailto:${SITE.securityMail}`}>{ui.footer.security}</a>
          <a href={routeHref('guide/contributing')}>
            {ui.footer.contribute} <External size={12} />
          </a>
        </nav>
      </div>
    </footer>
  );
}
