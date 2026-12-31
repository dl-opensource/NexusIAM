/**
 * Markdown 渲染管线。
 *
 * marked 只负责 CommonMark + GFM 到 HTML 的转换，站点需要的能力全部在 DOM 后处理阶段完成：
 * 标题锚点、表格横向滚动容器、代码块高亮与复制、GitHub 风格的提示块、图片资源替换、站内链接改写。
 * 不用 marked 的 renderer 定制这些，是因为 renderer 的入参形态在 12 与 13 之间发生过变化，
 * DOM 后处理与版本无关。
 *
 * 原文中的裸 HTML 一律转义后再进 DOM：文档站接受社区贡献，`<img onerror=...>` 这类写法
 * 不能变成可执行内容。
 *
 * 注入的界面措辞（复制按钮、提示块标题、锚点标签）按传入档位取自 `i18n.ts`；正文本身说哪种
 * 语言由 `content.ts` 选的镜像文件决定，两者无关，所以中文正文回退展示时按钮仍是英文。
 */
import { marked } from 'marked';
import { highlight } from './highlight';
import { docImage } from './assets';
import { DEFAULT_LANG, UI, type Lang } from './i18n';
import { routeHref } from './router';

marked.setOptions({ gfm: true, breaks: false });

export interface TocItem {
  id: string;
  level: number;
  text: string;
}

export interface RenderedDoc {
  html: string;
  toc: TocItem[];
}

/** 原文里的 `[!WARNING]` 之类标记只给出类型，提示块标题属于界面文案：它在 `i18n.ts` 里按档位取，
 *  因此英文页面不需要重复写一遍标签，中文页面回退展示时也能读出正确的严重级别措辞。 */
const COPY_ICON =
  '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>';

const escapeHtml = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

const renderer = new marked.Renderer();
renderer.html = (html: string) => escapeHtml(html);

/** 与 GitHub 的锚点规则同一取向：保留中日韩字符，空白转连字符，标点丢弃，重名加序号。 */
function slugify(text: string, used: Set<string>): string {
  const base =
    text
      .trim()
      .toLowerCase()
      .replace(/\s+/g, '-')
      .replace(/[^\p{L}\p{N}-]/gu, '') || 'section';
  let id = base;
  let n = 2;
  while (used.has(id)) {
    id = `${base}-${n}`;
    n += 1;
  }
  used.add(id);
  return id;
}

/** 把正文里的相对路径解析成仓库内以 `docs/` 起始的规范路径。 */
function normalize(docDir: string, href: string): string {
  const stack = docDir.split('/');
  for (const part of href.split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') stack.pop();
    else stack.push(part);
  }
  return stack.join('/');
}

const isExternal = (href: string): boolean => /^(?:https?:)?\/\//.test(href);
const isDangerous = (href: string): boolean => /^(?:javascript|data|vbscript):/i.test(href.trim());

/**
 * 渲染一篇文档。
 *
 * @param raw     已去掉 front matter 与一级标题的正文
 * @param docDir  该文档在仓库内的目录，形如 `docs/start` 或 `docs/en/start`，用于解析相对路径
 * @param route   该文档的站点路由，用于生成页内与跨页锚点
 * @param lang    界面档位，决定复制按钮、提示块标题与锚点无障碍标签的措辞
 */
export function renderDoc(raw: string, docDir: string, route: string, lang: Lang = DEFAULT_LANG): RenderedDoc {
  const copy = UI[lang].doc;
  const callouts: Record<string, string> = copy.callouts;
  const container = document.createElement('div');
  container.innerHTML = marked.parse(raw, { async: false, renderer }) as string;

  const used = new Set<string>();
  const toc: TocItem[] = [];

  for (const heading of Array.from(container.querySelectorAll('h2, h3, h4'))) {
    const text = (heading.textContent ?? '').trim();
    const id = slugify(text, used);
    heading.id = id;
    const anchor = document.createElement('a');
    anchor.className = 'hanchor';
    anchor.href = routeHref(route, id);
    anchor.setAttribute('aria-label', copy.anchorTo(text));
    anchor.textContent = '#';
    heading.appendChild(anchor);
    if (heading.tagName !== 'H4') {
      toc.push({ id, level: heading.tagName === 'H2' ? 2 : 3, text });
    }
  }

  for (const table of Array.from(container.querySelectorAll('table'))) {
    const wrap = document.createElement('div');
    wrap.className = 'table-wrap';
    table.replaceWith(wrap);
    wrap.appendChild(table);
  }

  for (const pre of Array.from(container.querySelectorAll('pre'))) {
    const code = pre.querySelector('code');
    if (!code) continue;
    const lang = /language-([\w-]+)/.exec(code.className || '')?.[1] ?? '';
    const source = code.textContent ?? '';
    const block = document.createElement('div');
    block.className = 'code-block';
    block.innerHTML =
      `<div class="code-head"><span class="code-lang">${escapeHtml(lang || 'text')}</span>` +
      `<button type="button" class="code-copy" data-role="copy">${COPY_ICON}<span>${escapeHtml(copy.copy)}</span></button></div>` +
      `<pre><code>${highlight(source, lang)}</code></pre>`;
    pre.replaceWith(block);
  }

  for (const quote of Array.from(container.querySelectorAll('blockquote'))) {
    const first = quote.querySelector('p');
    const mark = /^\[!(\w+)\]\s*/.exec(first?.textContent ?? '');
    const type = mark ? mark[1].toLowerCase() : '';
    const label = callouts[type];
    if (!first || !label) continue;
    first.textContent = (first.textContent ?? '').slice(mark![0].length);

    const children = Array.from(quote.childNodes);
    const box = document.createElement('div');
    box.className = 'callout';
    box.dataset.type = type;
    const title = document.createElement('p');
    title.className = 'callout-title';
    title.textContent = label;
    box.appendChild(title);
    quote.replaceWith(box);
    for (const child of children) box.appendChild(child);
  }

  for (const img of Array.from(container.querySelectorAll('img'))) {
    const src = img.getAttribute('src') ?? '';
    if (!isExternal(src)) {
      const key = normalize(docDir, src);
      const url = docImage(key);
      if (url !== key) img.src = url;
    }
    img.loading = 'lazy';
    img.decoding = 'async';
    img.removeAttribute('title');

    const parent = img.parentElement;
    const standalone = !!parent && parent.tagName === 'P' && parent.children.length === 1;
    const frame = document.createElement('div');
    frame.className = 'img-frame';

    if (standalone) {
      const figure = document.createElement('figure');
      parent!.replaceWith(figure);
      figure.appendChild(frame);
      frame.appendChild(img);
      const alt = img.alt.trim();
      if (alt) {
        const caption = document.createElement('figcaption');
        caption.textContent = alt;
        figure.appendChild(caption);
      }
    } else {
      img.replaceWith(frame);
      frame.appendChild(img);
    }
  }

  for (const link of Array.from(container.querySelectorAll('a'))) {
    const href = link.getAttribute('href') ?? '';
    if (isDangerous(href)) {
      link.replaceWith(...Array.from(link.childNodes));
      continue;
    }
    if (isExternal(href) || href.startsWith('mailto:')) {
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      continue;
    }
    if (href.startsWith('#') || !href.includes('.md')) continue;
    const [filePart, anchorPart] = href.split('#');
    const key = normalize(docDir, filePart).replace(/\.md$/, '');
    // 英文镜像内部的相对链接落在 `docs/en/` 下：路由不带语言，档位由 `content.ts` 决定，
    // 因此这里剥掉前缀还原成 canonical 路由。译文之间互链写在镜像内（GitHub 上读到英文），
    // 指向没有译文的页面则直接指向中文树，剥前缀与剥 `docs/` 的结果相同。
    const target = key.startsWith('docs/en/') ? key.slice('docs/en/'.length) : key.replace(/^docs\//, '');
    link.href = routeHref(target, anchorPart || undefined);
  }

  return { html: container.innerHTML, toc };
}
