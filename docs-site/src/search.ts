/**
 * 站内搜索。
 *
 * 全站 Markdown 在构建期就已打进 bundle，索引可以在首次打开搜索框时于本地建完，
 * 不需要服务端检索接口，也不引入 lunr / minisearch。
 *
 * 打分：标题命中权重最高，其次是小节标题与摘要，正文按出现次数累计；多词之间取交集，
 * 任一词完全不命中则该页不参与结果。
 *
 * 索引按档位各建一份并缓存：英文档下已翻译的页面用英文镜像建条目，未翻译的页面正文本就是
 * 中文，索引也只能是中文——这正是「搜得到看到的东西」。因此英文档里检索英文词不会因索引
 * 含中文内容而报错，只是命中的是那些尚未翻译页面的原文关键词。
 */
import { contentOf, PAGES, titleOf, type DocPage } from './content';
import type { Lang } from './i18n';
import type { GroupKey } from './manifest';

export interface Hit {
  route: string;
  title: string;
  groupKey: GroupKey | 'other';
  /** manifest 里的中文组名，语言表缺配时的兜底。 */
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
  desc: string;
}

let index: { lang: Lang; entries: Entry[] } | null = null;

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

function headingId(text: string): string {
  return (
    text
      .toLowerCase()
      .replace(/\s+/g, '-')
      .replace(/[^\p{L}\p{N}-]/gu, '') || 'section'
  );
}

function buildIndex(lang: Lang): Entry[] {
  if (index && index.lang === lang) return index.entries;
  const entries = PAGES.map((page) => {
    const text = contentOf(page, lang);
    const headings = Array.from(text.raw.matchAll(/^#{2,4}\s+(.+)$/gm)).map((m) => {
      const title = m[1].trim();
      return { id: headingId(title), text: title };
    });
    // 英文档下把中文标题并进检索串：从 GitHub 或搜索结果里带着中文题名过来的用户
    // 仍然能命中同一篇，代价只是每页多几个字符。
    const shown = titleOf(page, lang);
    const title = lang === 'en-US' && page.en ? `${shown} ${page.title}` : shown;
    return {
      page,
      title: title.toLowerCase(),
      headings,
      text: toPlainText(text.raw).toLowerCase(),
      desc: text.desc.toLowerCase(),
    };
  });
  index = { lang, entries };
  return entries;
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

export function search(query: string, lang: Lang, limit = 12): Hit[] {
  const terms = Array.from(new Set(query.trim().toLowerCase().split(/\s+/).filter(Boolean)));
  const entries = buildIndex(lang);
  if (terms.length === 0) {
    return entries.slice(0, limit).map(({ page }) => ({
      route: page.route,
      title: titleOf(page, lang),
      groupKey: page.groupKey,
      groupTitle: page.groupTitle,
      snippet: contentOf(page, lang).desc,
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
      const inDesc = entry.desc.includes(term);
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
      title: titleOf(entry.page, lang),
      groupKey: entry.page.groupKey,
      groupTitle: entry.page.groupTitle,
      anchor: terms.map((t) => entry.headings.find((h) => h.text.toLowerCase().includes(t))).find(Boolean)?.id,
      snippet: snippetAround(entry.text, primary),
      score,
    });
  }

  return hits.sort((a, b) => b.score - a.score).slice(0, limit);
}
