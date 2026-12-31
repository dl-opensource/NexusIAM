/**
 * 站点框架：顶栏、侧边目录、页内目录、页脚。
 *
 * 侧边目录在 1023px 以下变成抽屉，页内目录在 1439px 以下隐藏——
 * 断点取值与 `styles.css` 的媒体查询一一对应，改一处要同时改另一处。
 */
import { useEffect, useState } from 'react';
import { NAV, SITE, TOP_LINKS } from '../manifest';
import { routeHref } from '../router';
import { applyMode, currentMode, toggleMode } from '../theme';
import { Chevron, Github, Mark, Menu, Moon, SearchIcon, Sun, External } from './Icons';

applyMode(currentMode());

const COLLAPSE_KEY = 'nxi-docs-nav-collapsed';

function readCollapsed(): string[] {
  try {
    const raw = window.localStorage.getItem(COLLAPSE_KEY);
    return raw ? (JSON.parse(raw) as string[]) : [];
  } catch {
    return [];
  }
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
  const [dark, setDark] = useState(() => document.documentElement.dataset.theme === 'dark');

  return (
    <header className="topbar">
      <button className="icon-btn menu-btn" type="button" onClick={onToggleSidebar} aria-label="打开目录">
        <Menu size={19} />
      </button>

      <a className="brand-link" href="#/">
        <Mark size={26} />
        <span className="brand-text">
          Nexus<em>IAM</em>
        </span>
      </a>

      <nav className="topbar-nav">
        {TOP_LINKS.map((link) => (
          <a
            key={link.label}
            href={link.href}
            aria-current={link.route === route ? 'page' : undefined}
          >
            {link.label}
          </a>
        ))}
      </nav>

      <span className="topbar-spacer" />

      <button className="search-trigger" type="button" onClick={onOpenSearch}>
        <SearchIcon size={15} />
        <span>搜索文档</span>
        <span className="kbd">Ctrl K</span>
      </button>

      <a
        className="icon-btn"
        href={SITE.repo}
        target="_blank"
        rel="noopener noreferrer"
        aria-label="GitHub 仓库"
        title="GitHub"
      >
        <Github size={19} />
      </a>

      <button
        className="icon-btn theme-toggle"
        type="button"
        aria-label={dark ? '切换到亮色' : '切换到暗色'}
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
              <span>{group.title}</span>
              <Chevron size={14} className="chevron" />
            </button>
            <div className="nav-items">
              {group.items.map((item) => (
                <a
                  key={item.path}
                  className="nav-item"
                  href={routeHref(item.path)}
                  aria-current={item.path === route ? 'page' : undefined}
                  onClick={onNavigate}
                >
                  {item.title}
                </a>
              ))}
            </div>
          </div>
        );
      })}
    </aside>
  );
}

export function Toc({ items, active }: { items: { id: string; level: number; text: string }[]; active: string }) {
  if (items.length === 0) return null;
  const route = window.location.hash.replace(/^#\/?/, '').split('#')[0];

  return (
    <aside className="toc">
      <div className="toc-title">本页目录</div>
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
  return (
    <footer className="site-footer">
      <div className="site-footer-inner">
        <span>
          {SITE.name} 文档站 · {SITE.licence}
        </span>
        <nav>
          <a href={SITE.repo} target="_blank" rel="noopener noreferrer">
            源码仓库
          </a>
          <a href={SITE.issues} target="_blank" rel="noopener noreferrer">
            问题反馈
          </a>
          <a href={`mailto:${SITE.securityMail}`}>安全披露</a>
          <a href="#/guide/contributing">
            参与贡献 <External size={12} />
          </a>
        </nav>
      </div>
    </footer>
  );
}
