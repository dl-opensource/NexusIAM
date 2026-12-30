/**
 * 站内搜索。
 *
 * 全站 Markdown 在构建期就已打进 bundle，索引可以在首次打开搜索框时于本地建完，
 * 不需要服务端检索接口，也不引入 lunr / minisearch。
 *
 * 打分：标题命中权重最高，其次是小节标题与摘要，正文按出现次数累计；多词之间取交集，
 * 任一词完全不命中则该页不参与结果。
 */
import { PAGES, type DocPage } from './content';

export interface Hit {
  route: string;
  title: string;
  groupTitle: string;
  anchor?: string;
  snippet: string;
  score: number;
}

interface Entry {
  page: DocPage;
  title: string;
  headings: { id: string; text: string }[];
  text: string;
}

let index: Entry[] | null = null;

/** 去掉代码围栏、行内标记与链接语法，只留可检索的自然语言。 */
function toPlainText(markdown: string): string {
  return markdown
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`[^`\n]*`/g, ' ')
    .replace(/!\[[^\]]*\]\([^)]*\)/g, ' ')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/^\s*>{1,3}\s*/gm, '')
    .replace(/^\s*[|:-]+\s*$/gm, ' ')
    .replace(/\|/g, ' ')
    .replace(/[*_#]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function buildIndex(): Entry[] {
  if (index) return index;
  index = PAGES.map((page) => {
    const headings = Array.from(page.raw.matchAll(/^#{2,4}\s+(.+)$/gm)).map((m) => {
      const text = m[1].trim();
      return {
        id:
          text
            .toLowerCase()
            .replace(/\s+/g, '-')
            .replace(/[^\p{L}\p{N}-]/gu, '') || 'section',
        text,
      };
    });
    return { page, title: page.title.toLowerCase(), headings, text: toPlainText(page.raw).toLowerCase() };
  });
  return index;
}

function snippetAround(text: string, term: string): string {
  const at = text.indexOf(term);
  if (at < 0) return text.slice(0, 88);
  const start = Math.max(0, at - 34);
  const head = start > 0 ? '…' : '';
  return head + text.slice(start, Math.min(text.length, at + term.length + 56));
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** 高亮用的分段：命中的片段单独标出，避免把用户输入直接塞进 innerHTML。 */
export function markSegments(text: string, terms: string[]): { text: string; hit: boolean }[] {
  const live = terms.filter((t) => t.length > 0);
  if (live.length === 0) return [{ text, hit: false }];
  const re = new RegExp(`(${live.map(escapeRegExp).join('|')})`, 'gi');
  const out: { text: string; hit: boolean }[] = [];
  let last = 0;
  for (const m of Array.from(text.matchAll(re))) {
    if (m.index! > last) out.push({ text: text.slice(last, m.index!), hit: false });
    out.push({ text: m[0], hit: true });
    last = m.index! + m[0].length;
  }
  if (last < text.length) out.push({ text: text.slice(last), hit: false });
  return out;
}

export function search(query: string, limit = 12): Hit[] {
  const terms = Array.from(new Set(query.trim().toLowerCase().split(/\s+/).filter(Boolean)));
  const entries = buildIndex();
  if (terms.length === 0) {
    return entries.slice(0, limit).map(({ page }) => ({
      route: page.route,
      title: page.title,
      groupTitle: page.groupTitle,
      snippet: page.desc,
      score: 0,
    }));
  }

  const hits: Hit[] = [];
  for (const entry of entries) {
    let score = 0;
    let matched = true;
    for (const term of terms) {
      const inTitle = entry.title.includes(term);
      const heading = entry.headings.find((h) => h.text.toLowerCase().includes(term));
      const inDesc = entry.page.desc.toLowerCase().includes(term);
      const count = entry.text.split(term).length - 1;
      if (!inTitle && !heading && !inDesc && count === 0) {
        matched = false;
        break;
      }
      score += (inTitle ? 60 : 0) + (heading ? 24 : 0) + (inDesc ? 12 : 0) + Math.min(count, 8) * 3;
    }
    if (!matched) continue;

    const primary = terms.reduce(
      (best, term) => (entry.text.includes(best) ? term : best),
      terms[0],
    );
    hits.push({
      route: entry.page.route,
      title: entry.page.title,
      groupTitle: entry.page.groupTitle,
      anchor: terms.map((t) => entry.headings.find((h) => h.text.toLowerCase().includes(t))).find(Boolean)?.id,
      snippet: snippetAround(entry.text, primary),
      score,
    });
  }

  return hits.sort((a, b) => b.score - a.score).slice(0, limit);
}
