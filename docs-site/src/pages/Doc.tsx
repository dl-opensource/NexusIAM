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
import { GITHUB_FILE_BASE, PAGES, type DocPage } from '../content';
import { NAV } from '../manifest';
import { routeHref } from '../router';
import type { RenderedDoc } from '../markdown';
import { ArrowLeft, ArrowRight, External } from '../components/Icons';

/** 复制成功态的停留时长：够看清一次确认，又不至于挡住下一次操作。 */
const COPY_HOLD = 1600;

export function Doc({
  page,
  rendered,
  onActive,
  anchor,
}: {
  page: DocPage;
  rendered: RenderedDoc;
  onActive: (id: string) => void;
  /** 页内锚点，已由路由解码。标题 id 保留中日韩字符，自行切 location.hash 拿到的是
   *  percent-encoded 串，永远查不到元素，因此锚点只能从路由这一个真值来源取。 */
  anchor?: string;
}) {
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
        if (label) label.textContent = '已复制';
        window.setTimeout(() => {
          if (label) label.textContent = '复制';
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
        <nav className="breadcrumb">
          <a href="#/">文档</a>
          <span className="sep">/</span>
          <span className="current">{group?.title ?? page.groupTitle}</span>
          <span className="sep">/</span>
          <span>{page.title}</span>
        </nav>

        <div className="prose">
          <h1>{page.title}</h1>
          <div ref={host} onClick={onClick} dangerouslySetInnerHTML={{ __html: rendered.html }} />
        </div>

        <div className="pager">
          {prev ? (
            <a href={routeHref(prev.route)} data-side="prev">
              <span className="dir">
                <ArrowLeft size={13} /> 上一页
              </span>
              <span className="name">{prev.title}</span>
            </a>
          ) : (
            <span hidden />
          )}
          {next ? (
            <a href={routeHref(next.route)} data-side="next">
              <span className="dir">
                下一页 <ArrowRight size={13} />
              </span>
              <span className="name">{next.title}</span>
            </a>
          ) : (
            <span hidden />
          )}
        </div>

        <div className="doc-footer">
          <a href={`${GITHUB_FILE_BASE}${page.file}`} target="_blank" rel="noopener noreferrer">
            在 GitHub 上编辑本页 <External size={12} />
          </a>
          {copied ? <span className="copy-hint">已复制到剪贴板</span> : null}
        </div>
      </div>
    </>
  );
}

export function NotFound({ path }: { path: string }) {
  return (
    <div className="article">
      <h1 className="standalone-title">文档不存在</h1>
      <p className="prose">
        路由 <code>{path || '（空）'}</code> 没有对应的文档。从
        <a href="#/start/overview"> 产品概览 </a>
        开始，或使用 <kbd>Ctrl</kbd> <kbd>K</kbd> 搜索。
      </p>
    </div>
  );
}
