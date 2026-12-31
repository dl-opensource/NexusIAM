/**
 * 文档正文页。
 *
 * 三件事在这里发生：渲染 `markdown.ts` 产出的 HTML、维护页内目录的高亮项、
 * 处理正文里的两个交互（复制代码、点击锚点后滚动）。
 *
 * 复制按钮用事件委托而不是逐个绑定：正文 HTML 是字符串注入的，拿不到 React 节点引用。
 *
 * `dangerouslySetInnerHTML` 的输入来自构建期打包进 bundle 的仓库内 Markdown，不是运行时用户输入；
 * 原文中的裸 HTML 与危险协议链接已在 `markdown.ts` 转义或剔除，因此社区贡献的文档
 * 不会变成脚本注入通道。
 */
import { useEffect, useRef, useState } from 'react';
import { GITHUB_FILE_BASE, FIRST_TRANSLATED_ROUTE, hasVariant, PAGE_COUNT, PAGES, titleOf, TRANSLATED_COUNT, type DocPage, type DocText } from '../content';
import { NAV } from '../manifest';
import { groupLabel, setLang, UI, useLang } from '../i18n';
import { routeHref } from '../router';
import type { RenderedDoc } from '../markdown';
import { ArrowLeft, ArrowRight, External, Globe } from '../components/Icons';

/** 复制成功态的停留时长：够看清一次确认，又不至于挡住下一次操作。 */
const COPY_HOLD = 1600;

/**
 * 英文档下该页没有译文时的告示。
 *
 * 措辞只说事实：这一页还没有英译，下面看到的是中文原文。不粉饰成「英文版即将上线」，
 * 也不把页面藏起来——藏起来会让读者以为自己走错了站，而 404 更是纯粹的倒退。
 * 给出两个动作：把界面切回与内容一致的中文，或直接跳到已翻译的页面。
 */
function TranslationNotice() {
  const ui = UI['en-US'];
  return (
    <div className="lang-notice" role="note">
      <span className="lang-notice-icon" aria-hidden="true">
        <Globe size={15} />
      </span>
      <div className="lang-notice-main">
        <p className="lang-notice-title">{ui.doc.notice.title}</p>
        <p className="lang-notice-body">
          {ui.doc.notice.body} {ui.doc.notice.count(TRANSLATED_COUNT, PAGE_COUNT)}
        </p>
        <div className="lang-notice-actions">
          <button className="notice-btn" type="button" onClick={() => setLang('zh-CN')}>
            {ui.doc.notice.toChinese}
          </button>
          <a className="notice-link" href={routeHref(FIRST_TRANSLATED_ROUTE)}>
            {ui.doc.notice.toTranslated} <ArrowRight size={13} />
          </a>
        </div>
      </div>
    </div>
  );
}

export function Doc({
  page,
  text,
  rendered,
  onActive,
  anchor,
}: {
  page: DocPage;
  /** 当前档位实际渲染的那份正文，可能是中文回退。 */
  text: DocText;
  rendered: RenderedDoc;
  onActive: (id: string) => void;
  /** 页内锚点，已由路由解码。标题 id 保留中日韩字符，自行切 location.hash 拿到的是
   *  percent-encoded 串，永远查不到元素，因此锚点只能从路由这一个真值来源取。 */
  anchor?: string;
}) {
  const lang = useLang();
  const ui = UI[lang];
  const host = useRef<HTMLDivElement>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const root = host.current;
    if (!root) return;

    const headings = Array.from(root.querySelectorAll<HTMLElement>('h2[id], h3[id]'));
    if (headings.length === 0) {
      onActive('');
      return;
    }

    // 顶部留出的高度对应 sticky 顶栏，否则高亮会慢半屏。
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((entry) => entry.isIntersecting)
          .sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top)[0];
        if (visible) onActive(visible.target.id);
      },
      { rootMargin: '-72px 0px -66% 0px', threshold: [0, 1] },
    );
    headings.forEach((heading) => observer.observe(heading));
    return () => observer.disconnect();
  }, [page.route, rendered.html, onActive]);

  // anchor 必须在依赖里：同页内点不同标题时路由 path 与正文都没变，
  // 少了它这个 effect 不会重跑，表现就是「点了目录但正文不动」。
  useEffect(() => {
    if (!anchor) {
      window.scrollTo({ top: 0, behavior: 'auto' });
      return;
    }
    const target = document.getElementById(anchor);
    if (!target) {
      return;
    }
    // 等一帧再滚：正文是字符串注入的，同一轮里字体与表格高度还没定稿，
    // 立刻滚动会停在偏移过位的位置。
    let frame = requestAnimationFrame(() => target.scrollIntoView({ block: 'start' }));
    const settle = window.setTimeout(() => {
      frame = requestAnimationFrame(() => target.scrollIntoView({ block: 'start' }));
    }, 120);
    return () => {
      cancelAnimationFrame(frame);
      clearTimeout(settle);
    };
  }, [page.route, rendered.html, anchor]);

  const onClick = (event: React.MouseEvent) => {
    const trigger = (event.target as HTMLElement).closest<HTMLElement>('[data-role="copy"]');
    if (!trigger) return;
    const block = trigger.closest('.code-block');
    const code = block?.querySelector('pre')?.textContent ?? '';
    navigator.clipboard
      ?.writeText(code)
      .then(() => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), COPY_HOLD);
        // 正文是字符串注入的，拿不到 React 节点，成功态只能就地写在按钮上：
        // data-copied 驱动着色与弹跳，文案同步改，两者一起回到初态。
        const label = trigger.querySelector('span');
        trigger.dataset.copied = 'true';
        if (label) label.textContent = ui.doc.copied;
        window.setTimeout(() => {
          if (label) label.textContent = ui.doc.copy;
          delete trigger.dataset.copied;
        }, COPY_HOLD);
      })
      .catch(() => undefined);
  };

  const prev = PAGES[page.index - 1];
  const next = PAGES[page.index + 1];
  const group = NAV.find((entry) => entry.key === page.groupKey);

  return (
    <>
      <div className="article">
        {lang === 'en-US' && !hasVariant(page, lang) ? <TranslationNotice /> : null}

        <nav className="breadcrumb">
          <a href={routeHref('')}>{ui.doc.crumbRoot}</a>
          <span className="sep">/</span>
          <span className="current">{group ? groupLabel(lang, group.key, group.title) : page.groupTitle}</span>
          <span className="sep">/</span>
          <span>{titleOf(page, lang)}</span>
        </nav>

        <div className="prose">
          <h1>{titleOf(page, lang)}</h1>
          <div ref={host} onClick={onClick} dangerouslySetInnerHTML={{ __html: rendered.html }} />
        </div>

        <div className="pager">
          {prev ? (
            <a href={routeHref(prev.route)} data-side="prev">
              <span className="dir">
                <ArrowLeft size={13} /> {ui.doc.prev}
              </span>
              <span className="name">{titleOf(prev, lang)}</span>
            </a>
          ) : (
            <span hidden />
          )}
          {next ? (
            <a href={routeHref(next.route)} data-side="next">
              <span className="dir">
                {ui.doc.next} <ArrowRight size={13} />
              </span>
              <span className="name">{titleOf(next, lang)}</span>
            </a>
          ) : (
            <span hidden />
          )}
        </div>

        <div className="doc-footer">
          <a href={`${GITHUB_FILE_BASE}${text.file}`} target="_blank" rel="noopener noreferrer">
            {ui.doc.edit} <External size={12} />
          </a>
          {copied ? <span className="copy-hint">{ui.doc.copyHint}</span> : null}
        </div>
      </div>
    </>
  );
}

export function NotFound({ path }: { path: string }) {
  const ui = UI[useLang()];
  return (
    <div className="article">
      <h1 className="standalone-title">{ui.notFound.title}</h1>
      <p className="prose">
        {ui.notFound.bodyBefore}
        <code>{path || ui.notFound.emptyPath}</code>
        {ui.notFound.bodyMiddle}
        <a href={routeHref('start/overview')}> {ui.notFound.link} </a>
        {ui.notFound.bodyAfter}
        <kbd>Ctrl</kbd> <kbd>K</kbd>
        {ui.notFound.bodyTail}
      </p>
    </div>
  );
}
