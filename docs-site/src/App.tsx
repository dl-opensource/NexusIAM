/**
 * 站点入口。
 *
 * 首页不挂侧边目录：它承担产品主站的叙事，目录会打断阅读。进入任一文档后切换成
 * 「目录 / 正文 / 页内大纲」三栏，1439px 以下收起页内大纲，1023px 以下目录变抽屉。
 *
 * 档位在这里定下来，往下只传结果：正文取哪一份（`contentOf`）、渲染时用它所在目录解析
 * 相对路径（`dirOf`）、标题与 metadata 用哪套措辞，三处必须同源，否则会出现
 * 「英文标题配中文正文」这类无法解释的页面。
 */
import { useCallback, useEffect, useMemo, useState } from 'react';
import { contentOf, dirOf, findPage, titleOf } from './content';
import { UI, pageTitle, useLang } from './i18n';
import { renderDoc } from './markdown';
import { useRoute } from './router';
import { trackPageView } from './track';
import { Header, Scrim, Sidebar, SiteFooter, Toc } from './components/Chrome';
import { SearchDialog } from './components/SearchDialog';
import { Doc, NotFound } from './pages/Doc';
import { Home } from './pages/Home';

export default function App() {
  const route = useRoute();
  const lang = useLang();
  const ui = UI[lang];
  const [searchOpen, setSearchOpen] = useState(false);
  const [navOpen, setNavOpen] = useState(false);
  const [activeId, setActiveId] = useState('');

  const page = route.path ? findPage(route.path) : undefined;
  const text = page ? contentOf(page, lang) : undefined;
  const rendered = useMemo(
    () => (page && text ? renderDoc(text.raw, dirOf(text), page.route, lang) : null),
    [page, text, lang],
  );

  useEffect(() => {
    document.title = pageTitle(lang, page ? titleOf(page, lang) : undefined);
    // 文档页的 description 取该页摘要，比站级描述更贴合分享出去的链接
    const meta = document.head.querySelector<HTMLMetaElement>('meta[name="description"]');
    if (meta && page && text) meta.setAttribute('content', text.desc || ui.homeDescription);
    else if (meta) meta.setAttribute('content', ui.homeDescription);
  }, [page, text, lang, ui]);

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
          {page && text && rendered ? (
            <Doc page={page} text={text} rendered={rendered} onActive={onActive} anchor={route.anchor} />
          ) : (
            <NotFound path={route.path} />
          )}
        </main>
        {page && text && rendered ? <Toc items={rendered.toc} active={activeId} route={route.path} /> : null}
      </div>
      <Scrim open={navOpen} onClose={() => setNavOpen(false)} />
      <SiteFooter />
      <SearchDialog open={searchOpen} onClose={() => setSearchOpen(false)} />
    </div>
  );
}
