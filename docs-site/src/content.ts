/**
 * 文档内容层。
 *
 * 手册正文放在仓库根的 `docs/`，与站点代码分离：GitHub 可以直接渲染 `docs/` 下的 Markdown，
 * 站点又通过 `?raw` 把同一批文件打进 bundle，两处共用一份内容，不存在"站内容与仓库内容不一致"。
 *
 * 目录结构、分组与排序由 `manifest.ts` 决定，本文件只负责装载与索引：
 * manifest 里遗漏的文件会被追加到末尾的「未归类」，而不是静默丢失。
 */
import { NAV } from './manifest';

export interface DocPage {
  /** 站点路由，形如 `start/overview`。 */
  route: string;
  /** 仓库内路径，用于「在 GitHub 上编辑」链接。 */
  file: string;
  title: string;
  desc: string;
  raw: string;
  groupKey: string;
  groupTitle: string;
  /** 该页在全文顺序中的下标，用于上一页/下一页。 */
  index: number;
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

interface Loaded {
  route: string;
  file: string;
  title: string;
  desc: string;
  raw: string;
}

const LOADED = new Map<string, Loaded>();

for (const [modulePath, text] of Object.entries(RAW_FILES)) {
  const file = toKey(modulePath);
  // docs/README.md 是 GitHub 浏览目录时的说明页，不是站点文档
  if (file === 'docs/README.md') continue;
  const route = file.replace(/^docs\//, '').replace(/\.md$/, '');
  const { title, desc, body } = derive(text);
  LOADED.set(route, { route, file, title, desc, raw: body });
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
      title: item.title || loaded.title,
      groupKey: group.key,
      groupTitle: group.title,
      index: PAGES.length,
    });
  }
}

for (const [route, loaded] of LOADED) {
  if (seen.has(route)) continue;
  console.warn(`[docs] 文档未进入导航：docs/${route}.md`);
  PAGES.push({ ...loaded, groupKey: 'other', groupTitle: UNGROUPED, index: PAGES.length });
}

export const PAGES_BY_ROUTE = new Map(PAGES.map((page) => [page.route, page]));

export function findPage(route: string): DocPage | undefined {
  return PAGES_BY_ROUTE.get(route);
}

/** 该文档在仓库内的目录，用于解析正文里的相对路径。 */
export function dirOf(page: DocPage): string {
  return page.file.slice(0, page.file.lastIndexOf('/'));
}

export const GITHUB_FILE_BASE =
  'https://github.com/dl-opensource/NexusIAM/blob/main/';
