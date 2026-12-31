/**
 * 文档内容层。
 *
 * 手册正文放在仓库根的 `docs/`，与站点代码分离：GitHub 可以直接渲染 `docs/` 下的 Markdown，
 * 站点又通过 `?raw` 把同一批文件打进 bundle，两处共用一份内容，不存在"站内容与仓库内容不一致"。
 *
 * 目录结构、分组与排序由 `manifest.ts` 决定，本文件只负责装载与索引：
 * manifest 里遗漏的文件会被追加到末尾的「未归类」，而不是静默丢失。
 *
 * 英文版按镜像目录约定放在 `docs/en/<route>.md`（路由与中文页一一对应），装载成对应页面的
 * `en` 字段，而不是当成一篇新文档。选镜像而不是 front matter，是因为 front matter 要动
 * 每一篇中文正文才能声明译文在哪，而镜像目录在 GitHub 上是能直接点开读完的独立文件。
 * 约定细节与投稿方式见 `docs/guide/development.md`。
 */
import { NAV, type GroupKey } from './manifest';
import type { Lang } from './i18n';

/** 英文镜像目录的前缀；出现在这里的路径不会成为独立页面。 */
const EN_PREFIX = 'docs/en/';

/** 一篇文档在某种语言下的取值。 */
export interface DocText {
  title: string;
  desc: string;
  /** 去掉 front matter 与一级标题的正文。 */
  raw: string;
  /** 仓库内路径，用于「在 GitHub 上编辑」链接与图片寻址。 */
  file: string;
}

export interface DocPage {
  /** 站点路由，形如 `start/overview`；路由本身不带语言，语言由档位与镜像文件决定。 */
  route: string;
  /** 仓库内路径，用于「在 GitHub 上编辑」链接。 */
  file: string;
  title: string;
  desc: string;
  raw: string;
  groupKey: GroupKey | 'other';
  groupTitle: string;
  /** 该页在全文顺序中的下标，用于上一页/下一页。 */
  index: number;
  /** 英文镜像 `docs/en/<route>.md`；没有则为 undefined，英文档下回退中文正文。 */
  en?: DocText;
}

const RAW_FILES = import.meta.glob('../../docs/**/*.md', {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

function toKey(modulePath: string): string {
  return modulePath.replace(/^\.\.\/\.\.\//, '');
}

/** 解析文档头部 `---` 包裹的键值块；只支持 `key: value` 一行一对。 */
function readFrontMatter(raw: string): { meta: Record<string, string>; body: string } {
  if (!raw.startsWith('---')) return { meta: {}, body: raw };
  const end = raw.indexOf('\n---', 3);
  if (end < 0) return { meta: {}, body: raw };
  const block = raw.slice(raw.indexOf('\n') + 1, end);
  const meta: Record<string, string> = {};
  for (const line of block.split('\n')) {
    const sep = line.indexOf(':');
    if (sep <= 0) continue;
    meta[line.slice(0, sep).trim()] = line.slice(sep + 1).trim();
  }
  return { meta, body: raw.slice(end + 4).replace(/^\r?\n/, '') };
}

/** 取正文第一个一级标题作为标题，第一个非空段落作为摘要。 */
function derive(raw: string): { title: string; desc: string; body: string } {
  const { meta, body } = readFrontMatter(raw);
  const heading = /^#\s+(.+)$/m.exec(body);
  const title = meta.title || (heading ? heading[1].trim() : '未命名文档');
  // 一级标题由站点自身渲染，正文里去掉，否则页面上会出现两个标题
  const stripped = heading ? body.slice(0, heading.index) + body.slice(body.indexOf('\n', heading.index) + 1) : body;
  if (meta.desc) return { title, desc: meta.desc, body: stripped };
  const rest = stripped;
  const para = rest
    .split(/\r?\n\s*\r?\n/)
    .map((chunk) => chunk.trim())
    .find((chunk) => chunk && !chunk.startsWith('#') && !chunk.startsWith('|') && !chunk.startsWith('>'));
  return { title, desc: (para || '').replace(/[*`_[\]()]/g, '').slice(0, 120), body: stripped };
}

function load(file: string, text: string): DocText {
  const { title, desc, body } = derive(text);
  return { title, desc, raw: body, file };
}

const LOADED = new Map<string, DocText>();
/** 英文镜像按去掉 `en/` 的路由归档。 */
const EN_LOADED = new Map<string, DocText>();

for (const [modulePath, text] of Object.entries(RAW_FILES)) {
  const file = toKey(modulePath);
  // docs/README.md 是 GitHub 浏览目录时的说明页，不是站点文档
  if (file === 'docs/README.md') continue;
  if (file.startsWith(EN_PREFIX)) {
    EN_LOADED.set(file.slice(EN_PREFIX.length).replace(/\.md$/, ''), load(file, text));
    continue;
  }
  LOADED.set(file.replace(/^docs\//, '').replace(/\.md$/, ''), load(file, text));
}

const UNGROUPED = '未归类';

export const PAGES: DocPage[] = [];
const seen = new Set<string>();

for (const group of NAV) {
  for (const item of group.items) {
    const loaded = LOADED.get(item.path);
    if (!loaded) {
      console.warn(`[docs] manifest 引用了不存在的文档：docs/${item.path}.md`);
      continue;
    }
    if (seen.has(item.path)) continue;
    seen.add(item.path);
    PAGES.push({
      ...loaded,
      route: item.path,
      title: item.title || loaded.title,
      groupKey: group.key,
      groupTitle: group.title,
      index: PAGES.length,
      en: EN_LOADED.get(item.path),
    });
  }
}

for (const [route, loaded] of LOADED) {
  if (seen.has(route)) continue;
  console.warn(`[docs] 文档未进入导航：docs/${route}.md`);
  PAGES.push({ ...loaded, route, groupKey: 'other', groupTitle: UNGROUPED, index: PAGES.length });
}

// 镜像文件必须挂在已存在的中文页上：路由由中文树定义，孤立的译文永远进不了站点。
for (const route of EN_LOADED.keys()) {
  if (!LOADED.has(route)) {
    console.warn(`[docs] 英文镜像没有对应的中文文档：${EN_PREFIX}${route}.md`);
  }
}

export const PAGES_BY_ROUTE = new Map(PAGES.map((page) => [page.route, page]));

export function findPage(route: string): DocPage | undefined {
  return PAGES_BY_ROUTE.get(route);
}

export const PAGE_COUNT = PAGES.length;

/** 已有英文镜像的页面数，用于回退提示里的进度，不写死在文案里。 */
export const TRANSLATED_COUNT = PAGES.filter((page) => page.en).length;

/** 第一个有英文镜像的路由，回退提示的跳转目标。 */
export const FIRST_TRANSLATED_ROUTE =
  PAGES.find((page) => page.en)?.route ?? PAGES[0]?.route ?? '';

/** 该页在给定档位下是否有自己的译文（中文档恒为真）。 */
export function hasVariant(page: DocPage, lang: Lang): boolean {
  return lang === 'zh-CN' || !!page.en;
}

/** 取该档位应当渲染的那份正文；英文缺失时回退中文，绝不给空白页或 404。 */
export function contentOf(page: DocPage, lang: Lang): DocText {
  return lang === 'en-US' && page.en ? page.en : page;
}

/**
 * 目录、面包屑与翻页用的标题。
 *
 * 中文档取 manifest 的短标题（目录措辞）；英文档取英文镜像自己的标题，
 * 没有镜像的页面继续显示中文标题——目录不能替一篇中文正文声称自己是英文页。
 */
export function titleOf(page: DocPage, lang: Lang): string {
  return lang === 'en-US' && page.en ? page.en.title : page.title;
}

/** 该文档在仓库内的目录，用于解析正文里的相对路径。 */
export function dirOf(text: DocText): string {
  return text.file.slice(0, text.file.lastIndexOf('/'));
}

export const GITHUB_FILE_BASE =
  'https://github.com/dl-opensource/NexusIAM/blob/main/';
