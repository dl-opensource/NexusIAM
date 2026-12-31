/**
 * 站点入口。
 *
 * 首页不挂侧边目录：它承担产品主站的叙事，目录会打断阅读。进入任一文档后切换成
 * 「目录 / 正文 / 页内大纲」三栏，1439px 以下收起页内大纲，1023px 以下目录变抽屉。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import { dirOf, findPage } from './content';
import { SITE } from './manifest';
import { renderDoc } from './markdown';
import { useRoute } from './router';
import { trackPageView } from './track';
import { Header, Scrim, Sidebar, SiteFooter, Toc } from './components/Chrome';
import { SearchDialog } from './components/SearchDialog';
import { Doc, NotFound } from './pages/Doc';
import { Home } from './pages/Home';

export default function App() {
  const route = useRoute();
  const [searchOpen, setSearchOpen] = useState(false);
  const [navOpen, setNavOpen] = useState(false);
  const [activeId, setActiveId] = useState('');

  const page = route.path ? findPage(route.path) : undefined;
  const rendered = useMemo(
    () => (page ? renderDoc(page.raw, dirOf(page), page.route) : null),
    [page],
  );

  useEffect(() => {
    document.title = page ? `${page.title} · ${SITE.name} 文档` : `${SITE.name} 文档 · ${SITE.tagline}`;
  }, [page]);

  useEffect(() => {
    trackPageView(route.path);
    setNavOpen(false);
    if (!route.anchor) setActiveId('');
  }, [route.path, route.anchor]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      const typing = !!target && /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName);
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setSearchOpen(true);
      } else if (event.key === '/' && !typing && !searchOpen) {
        event.preventDefault();
        setSearchOpen(true);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [searchOpen]);

  const onActive = useCallback((id: string) => setActiveId(id), []);

  if (!route.path) {
    return (
      <div className="shell">
        <Header route="" onOpenSearch={() => setSearchOpen(true)} onToggleSidebar={() => setNavOpen((v) => !v)} />
        <Home />
        <SiteFooter />
        <SearchDialog open={searchOpen} onClose={() => setSearchOpen(false)} />
      </div>
    );
  }

  return (
    <div className="shell">
      <Header
        route={route.path}
        onOpenSearch={() => setSearchOpen(true)}
        onToggleSidebar={() => setNavOpen((v) => !v)}
      />
      <div className={`body-grid${rendered && rendered.toc.length > 0 ? ' with-toc' : ''}`}>
        <Sidebar route={route.path} open={navOpen} onNavigate={() => setNavOpen(false)} />
        <main className="main">
          {page && rendered ? (
            <Doc page={page} rendered={rendered} onActive={onActive} anchor={route.anchor} />
          ) : (
            <NotFound path={route.path} />
          )}
        </main>
        {page && rendered ? <Toc items={rendered.toc} active={activeId} /> : null}
      </div>
      <Scrim open={navOpen} onClose={() => setNavOpen(false)} />
      <SiteFooter />
      <SearchDialog open={searchOpen} onClose={() => setSearchOpen(false)} />
    </div>
  );
}
