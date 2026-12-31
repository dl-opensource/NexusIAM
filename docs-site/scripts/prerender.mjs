/**
 * 文档站预渲染：为每个文档页产出一份含完整正文 HTML 的静态文件，让搜索引擎能收录真实 URL。
 *
 * 运行时机：`vite build`（客户端产物已落到 dist/）之后。见 package.json 的 `build`。
 *
 * 步骤：
 *  1. 用 jsdom 提供最小 DOM（markdown.ts 的 renderDoc 会 document.createElement / querySelectorAll，
 *     i18n.ts 顶层会 applyLang 读写 window / document）。
 *  2. 第二次 vite 构建，把 src/prerender-entry.ts 打成能在 Node 里 import 的 SSR bundle，
 *     沿用同一份 base 与 fs.allow，确保仓库根 docs 目录下的 Markdown 仍被 glob 匹配到。
 *  3. 对每个页面 × 每个可用语言调用真实的 renderDoc，套上与运行时同构的容器结构，写
 *     dist/[route]/index.html（英文 dist/en/[route]/index.html，仅对 hasVariant 为真的页面）。
 *  4. 生成 sitemap.xml、robots.txt，并回填 dist/index.html 的首页 metadata。
 *
 * 数量与 PAGES.length / TRANSLATED_COUNT 不一致时非零退出。
 */
import { readFileSync, writeFileSync, mkdirSync, rmSync, existsSync, readdirSync, statSync } from 'node:fs';
import { join, dirname, posix } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'vite';
import { JSDOM } from 'jsdom';

const here = dirname(fileURLToPath(import.meta.url));
const siteDir = join(here, '..'); // docs-site
const repoRoot = join(siteDir, '..'); // 仓库根（docs/ 在这里）
const distDir = join(siteDir, 'dist');
const prerenderDir = join(siteDir, '.prerender');

function fail(msg) {
  console.error(`[prerender] ${msg}`);
  process.exit(1);
}

/* ---------------- 1. 客户端产物：解析真实资源文件名 ---------------- */

const clientIndex = join(distDir, 'index.html');
if (!existsSync(clientIndex)) fail(`找不到 ${clientIndex}，请先跑 vite build`);
const clientHtml = readFileSync(clientIndex, 'utf8');

// vite 注入的 module script 与 stylesheet，取它们的相对路径（形如 ./assets/index-XXXX.js）
const jsMatch = clientHtml.match(/<script[^>]*type="module"[^>]*src="([^"]+)"/);
const cssMatch = clientHtml.match(/<link[^>]*rel="stylesheet"[^>]*href="([^"]+)"/);
if (!jsMatch || !cssMatch) fail('dist/index.html 里没找到 module script 或 stylesheet 链接');
const clientJsRef = jsMatch[1]; // ./assets/index-XXXX.js
const clientCssRef = cssMatch[1]; // ./assets/index-XXXX.css

/* ---------------- 2. 第二次 vite 构建：SSR bundle ---------------- */

console.log('[prerender] 构建 SSR bundle…');
rmSync(prerenderDir, { recursive: true, force: true });
const ssrEntry = join(siteDir, 'src', 'prerender-entry.ts');
try {
  // 用 vite 的 Node API 而非 shell 调 vite（Windows 下 corepack 是 .cmd，spawn 不稳）。
  // 传 configFile 复用同一份 base('./') 与 server.fs.allow(['..'])，确保 ../../docs 仍被匹配。
  await build({
    configFile: join(siteDir, 'vite.config.ts'),
    root: siteDir,
    logLevel: 'warn',
    build: {
      ssr: ssrEntry,
      outDir: '.prerender',
      emptyOutDir: true,
      minify: false,
      sourcemap: false,
      rollupOptions: { output: { entryFileNames: 'prerender-entry.js' } },
    },
    ssr: { noExternal: ['react', 'react-dom', 'marked'] },
  });
} catch (e) {
  fail(`SSR bundle 构建失败：${e && e.message ? e.message : e}`);
}
const ssrBundle = join(prerenderDir, 'prerender-entry.js');
if (!existsSync(ssrBundle)) fail(`SSR bundle 未生成：${ssrBundle}`);

/* ---------------- 3. 注入 DOM 全局，再 import SSR bundle ---------------- */

const dom = new JSDOM('<!doctype html><html lang="zh-CN"><head></head><body></body></html>', {
  url: 'https://doc.nxi.devloom.cn/',
});
globalThis.window = dom.window;
globalThis.document = dom.window.document;
// 注意：Node 24 已内置只读的 globalThis.navigator（含 language/languages），不要覆盖它——
// i18n 顶层 applyLang 只是初始化默认档位的短暂状态，每页真正的 <html lang>/metadata 由
// 本脚本按页重写，与该初值无关。若强行赋值会抛「only a getter」。
// markdown.ts 顶层用到 DOM 构造函数（Element 等），一并注入以策安全。
globalThis.HTMLElement = dom.window.HTMLElement;
globalThis.Element = dom.window.Element;
globalThis.Node = dom.window.Node;

const m = await import(pathToFileURL(ssrBundle).href);
const {
  PAGES,
  NAV,
  PAGE_COUNT,
  TRANSLATED_COUNT,
  renderDoc,
  contentOf,
  dirOf,
  hasVariant,
  titleOf,
  groupLabel,
  routeHref,
  pageTitle,
  UI,
  SITE,
  GITHUB_FILE_BASE,
} = m;

const LANGS = ['zh-CN', 'en-US'];
const siteRoot = SITE.docs.replace(/\/+$/, ''); // 站点绝对根，用于 canonical / og / sitemap

/* ---------------- 工具 ---------------- */

/** 由输出目录相对 dist 的深度算出资源前缀（无尾斜杠），如深度 2 → '../..'。 */
function assetPrefix(relDir) {
  const depth = relDir ? relDir.split('/').filter(Boolean).length : 0;
  return depth === 0 ? '.' : '../'.repeat(depth).replace(/\/$/, '');
}

/** 把 route 归一为输出目录相对 dist 的路径段（英文加 en/ 前缀）。 */
function relDirOf(lang, route) {
  const segs = lang === 'en-US' ? ['en', ...route.split('/')] : route.split('/');
  return posix.join(...segs);
}

/** 把页面绝对 URL（不含尾部斜杠差异）规范化为带尾斜杠。 */
function pageUrl(lang, route) {
  const seg = lang === 'en-US' ? `en/${route}` : route;
  return `${siteRoot}/${seg}/`;
}

function escHtml(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
function escAttr(s) {
  return escHtml(s).replace(/"/g, '&quot;');
}

/* ---------------- head 构造 ---------------- */

function headFor({ lang, title, desc, canonical, prefix, ogType = 'article', alternates }) {
  const ui = UI[lang];
  const ogUrl = canonical;
  const ogImage = `${siteRoot}/og.png`;
  const lines = [];
  lines.push('<!doctype html>');
  lines.push(`<html lang="${lang}">`);
  lines.push('<head>');
  lines.push('<meta charset="UTF-8" />');
  lines.push('<meta name="viewport" content="width=device-width, initial-scale=1.0" />');
  lines.push('<meta name="color-scheme" content="light dark" />');
  lines.push(`<title>${escHtml(title)}</title>`);
  lines.push(`<meta name="description" content="${escAttr(desc)}" />`);
  lines.push(`<link rel="icon" type="image/svg+xml" href="${prefix}/favicon.svg" />`);
  lines.push('<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)" />');
  lines.push('<meta name="theme-color" content="#0d1117" media="(prefers-color-scheme: dark)" />');
  lines.push(`<meta property="og:type" content="${ogType}" />`);
  lines.push(`<meta property="og:site_name" content="${escAttr(ui.siteTitle)}" />`);
  lines.push(`<meta property="og:title" content="${escAttr(title)}" />`);
  lines.push(`<meta property="og:description" content="${escAttr(desc)}" />`);
  lines.push(`<meta property="og:url" content="${escAttr(ogUrl)}" />`);
  lines.push(`<meta property="og:image" content="${escAttr(ogImage)}" />`);
  lines.push('<meta property="og:image:width" content="1200" />');
  lines.push('<meta property="og:image:height" content="630" />');
  lines.push('<meta property="og:image:type" content="image/png" />');
  lines.push('<meta property="og:image:alt" content="NexusIAM 控制台概览" />');
  lines.push('<meta name="twitter:card" content="summary_large_image" />');
  lines.push(`<meta name="twitter:title" content="${escAttr(title)}" />`);
  lines.push(`<meta name="twitter:description" content="${escAttr(desc)}" />`);
  lines.push(`<meta name="twitter:image" content="${escAttr(ogImage)}" />`);
  lines.push(`<meta property="og:locale" content="${escAttr(ui.ogLocale)}" />`);
  lines.push('<meta property="og:locale:alternate" content="zh_CN" />');
  lines.push('<meta property="og:locale:alternate" content="en_US" />');
  // canonical（绝对地址）
  lines.push(`<link rel="canonical" href="${escAttr(canonical)}" />`);
  // hreflang 互指：由调用方给定 alternates 列表
  for (const [hreflang, href] of alternates) {
    lines.push(`<link rel="alternate" hreflang="${hreflang}" href="${escAttr(href)}" />`);
  }
  lines.push(`<link rel="stylesheet" href="${prefix}/${clientCssRef.replace(/^\.\//, '')}" />`);
  lines.push(`<script type="module" src="${prefix}/${clientJsRef.replace(/^\.\//, '')}"></script>`);
  lines.push(`</head>`);
  return lines.join('\n');
}

/** 某页的 hreflang 集合：中英互指；只有中文版时只指自己（zh-CN + x-default）。 */
function alternatesFor(page, hasEn) {
  const zh = pageUrl('zh-CN', page.route);
  if (!hasEn) return [
    ['zh-CN', zh],
    ['x-default', zh],
  ];
  const en = pageUrl('en-US', page.route);
  return [
    ['zh-CN', zh],
    ['en-US', en],
    ['x-default', zh],
  ];
}

/* ---------------- JSON-LD ---------------- */

function jsonLdFor({ lang, page, title, desc, canonical, lastmod }) {
  const ui = UI[lang];
  const rootUrl = `${siteRoot}/`;
  const graph = [
    {
      '@type': 'TechArticle',
      '@id': canonical,
      headline: title,
      description: desc,
      inLanguage: lang,
      url: canonical,
      isPartOf: { '@type': 'WebSite', name: ui.siteTitle, url: rootUrl },
      // 只写能取到真值的字段：作者/日期不编造，dateModified 仅在拿到 mtime 时给出
      ...(lastmod ? { dateModified: lastmod } : {}),
    },
    {
      '@type': 'BreadcrumbList',
      itemListElement: [
        { '@type': 'ListItem', position: 1, name: ui.doc.crumbRoot, item: rootUrl },
        { '@type': 'ListItem', position: 2, name: title, item: canonical },
      ],
    },
  ];
  const body = JSON.stringify({ '@context': 'https://schema.org', '@graph': graph });
  return `<script type="application/ld+json">${body.replace(/</g, '\\u003c')}</script>`;
}

/* ---------------- 正文容器 ----------------
 *
 * 关键：调用 renderDoc 之前，prerender.mjs 已把 jsdom 的地址 reconfigure 到该页的真实路径
 * （英文页含 en/）。因此 renderDoc 内部经 routeHref 生成的 hanchor 与跨页 .md 链接，本身就是
 * 按当前页深度算好的相对 URL——直接注入即可，无需再改写，避免与运行时产生第二套链接逻辑。
 */

function bodyFor({ lang, page, text, rendered, title }) {
  const ui = UI[lang];
  const crumb =
    `<nav class="breadcrumb">` +
    `<a href="${escAttr(routeHref(''))}">${escHtml(ui.doc.crumbRoot)}</a>` +
    `<span class="sep">/</span>` +
    `<span class="current">${escHtml(page.groupTitle)}</span>` +
    `<span class="sep">/</span>` +
    `<span>${escHtml(title)}</span>` +
    `</nav>`;

  const prose = `<div class="prose"><h1>${escHtml(title)}</h1>${rendered.html}</div>`;

  const prev = PAGES[page.index - 1];
  const next = PAGES[page.index + 1];
  const pagerItems = [];
  if (prev) {
    pagerItems.push(
      `<a href="${escAttr(routeHref(prev.route))}" data-side="prev"><span class="dir">${escHtml(ui.doc.prev)}</span><span class="name">${escHtml(titleOf(prev, lang))}</span></a>`,
    );
  }
  if (next) {
    pagerItems.push(
      `<a href="${escAttr(routeHref(next.route))}" data-side="next"><span class="dir">${escHtml(ui.doc.next)}</span><span class="name">${escHtml(titleOf(next, lang))}</span></a>`,
    );
  }
  const pager = pagerItems.length ? `<div class="pager">${pagerItems.join('')}</div>` : '';

  const edit = `<a href="${escAttr(GITHUB_FILE_BASE + text.file)}" target="_blank" rel="noopener noreferrer">${escHtml(ui.doc.edit)}</a>`;
  const footer = `<div class="doc-footer">${edit}</div>`;

  return (
    `<body>\n<div id="root">\n<div class="shell">\n<div class="body-grid">\n<main class="main">` +
    `\n<div class="article">${crumb}${prose}${pager}${footer}</div>` +
    `\n</main>\n</div>\n</div>\n</div>\n</body>\n</html>`
  );
}

/* ---------------- 主流程 ---------------- */

const sitemapUrls = []; // { loc, alternates:[{hreflang,href}], lastmod? }
let htmlCount = 0;
let zhCount = 0;
let enCount = 0;

/** 取源 Markdown 文件的修改时间（ISO 日期）；取不到返回 undefined，据此省略 lastmod/dateModified。 */
function lastmodOf(file) {
  try {
    return statSync(join(repoRoot, file)).mtime.toISOString().slice(0, 10);
  } catch {
    return undefined;
  }
}

for (const page of PAGES) {
  for (const lang of LANGS) {
    if (!hasVariant(page, lang)) continue;
    const text = contentOf(page, lang);
    const title = titleOf(page, lang);
    const desc = text.desc || UI[lang].homeDescription;

    const canonical = pageUrl(lang, page.route);
    // 让 renderDoc / routeHref 按「当前页真实路径」产出深度正确的相对链接：
    // 把 jsdom 地址 reconfigure 到该页的绝对 URL（英文页含 en/），已验证 location.pathname 与
    // document.baseURI 随之更新。
    dom.reconfigure({ url: canonical });

    const rendered = renderDoc(text.raw, dirOf(text), page.route, lang);

    const relDir = relDirOf(lang, page.route);
    const prefix = assetPrefix(relDir);
    const hasEn = hasVariant(page, 'en-US');
    const lastmod = lastmodOf(text.file);

    const head = headFor({
      lang,
      title: pageTitle(lang, title),
      desc,
      canonical,
      prefix,
      ogType: 'article',
      alternates: alternatesFor(page, hasEn),
    });
    const jsonld = jsonLdFor({ lang, page, title, desc, canonical, lastmod });
    const body = bodyFor({ lang, page, text, rendered, title });

    const outDir = join(distDir, ...relDir.split('/'));
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, 'index.html'), `${head}\n${jsonld}\n${body}`, 'utf8');
    htmlCount += 1;
    if (lang === 'zh-CN') zhCount += 1;
    else enCount += 1;

    sitemapUrls.push({ loc: canonical, alternates: alternatesFor(page, hasEn), lastmod });
  }
}

// 首页：只补 metadata，不改正文结构（React 挂载后接管）
{
  const prefix = '.';
  const ui = UI['zh-CN'];
  const homeUrl = `${siteRoot}/`;
  const head = headFor({
    lang: 'zh-CN',
    title: UI['zh-CN'].homeTitle,
    desc: UI['zh-CN'].homeDescription,
    canonical: homeUrl,
    prefix,
    ogType: 'website',
    alternates: [
      ['zh-CN', homeUrl],
      ['x-default', homeUrl],
    ],
  });
  const jsonld = `<script type="application/ld+json">${JSON.stringify({
    '@context': 'https://schema.org',
    '@type': 'WebSite',
    name: ui.siteTitle,
    url: homeUrl,
  }).replace(/</g, '\\u003c')}</script>`;
  // 首页不跑 React SSR（Home 用 IntersectionObserver 等浏览器 API），改为直接写一份
  // 可抓取的正文：站点摘要 + 全部文档的内链。createRoot 挂载会替换掉这些子节点，
  // 所以它只服务于不执行脚本的爬虫与禁用 JS 的访客，不参与运行时渲染。
  const toc = NAV.map((group) => {
    const items = PAGES.filter((page) => page.groupKey === group.key)
      .map((page) => `<li><a href="./${page.route}/">${esc(titleOf(page, 'zh-CN'))}</a></li>`)
      .join('');
    if (!items) return '';
    return `<h2>${esc(groupLabel('zh-CN', group.key, group.title))}</h2>\n<ul>${items}</ul>`;
  }).join('\n');
  const body = [
    '<body>',
    '<div id="root">',
    `<h1>${esc(ui.siteTitle)}</h1>`,
    `<p>${esc(ui.homeDescription)}</p>`,
    '<nav aria-label="文档目录">',
    toc,
    '</nav>',
    `<p>共 ${PAGE_COUNT} 篇文档。部署：在服务器上执行 <code>bash install.sh --base-url https://iam.example.com</code>，`
      + '一条命令拉起控制台、网关、数据库与缓存。</p>',
    '</div>',
    '</body>',
    '</html>',
  ].join('\n');
  writeFileSync(clientIndex, `${head}\n${jsonld}\n${body}`, 'utf8');
  htmlCount += 1;
}

/* ---------------- sitemap + robots ---------------- */

function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

const entries = sitemapUrls.map((u) => {
  const links = u.alternates
    .filter(([hl]) => hl !== 'x-default')
    .map(([hl, href]) => `<xhtml:link rel="alternate" hreflang="${hl}" href="${esc(href)}"/>`)
    .join('');
  const xdefault = u.alternates.find(([hl]) => hl === 'x-default');
  const xd = xdefault ? `<xhtml:link rel="alternate" hreflang="x-default" href="${esc(xdefault[1])}"/>` : '';
  const lm = u.lastmod ? `<lastmod>${u.lastmod}</lastmod>` : '';
  return `  <url>\n    <loc>${esc(u.loc)}</loc>\n    ${links}${xd}${lm}\n  </url>`;
});
// 首页也进 sitemap
const homeLoc = `${siteRoot}/`;
entries.unshift(
  `  <url>\n    <loc>${esc(homeLoc)}</loc>\n    <xhtml:link rel="alternate" hreflang="zh-CN" href="${esc(homeLoc)}"/><xhtml:link rel="alternate" hreflang="x-default" href="${esc(homeLoc)}"/>\n  </url>`,
);

const sitemap = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n${entries.join('\n')}\n</urlset>\n`;
writeFileSync(join(distDir, 'sitemap.xml'), sitemap, 'utf8');

const robots = `User-agent: *\nAllow: /\n\nSitemap: ${siteRoot}/sitemap.xml\n`;
writeFileSync(join(distDir, 'robots.txt'), robots, 'utf8');

/* ---------------- 清理 ---------------- */

rmSync(prerenderDir, { recursive: true, force: true });

/* ---------------- 校验 + 汇总 ---------------- */

const problems = [];
if (zhCount !== PAGES.length) problems.push(`中文静态页数 ${zhCount} ≠ PAGES.length ${PAGES.length}`);
if (enCount !== TRANSLATED_COUNT) problems.push(`英文静态页数 ${enCount} ≠ TRANSLATED_COUNT ${TRANSLATED_COUNT}`);

// 双向核对 sitemap ↔ dist
const locToFile = (loc) => {
  const rel = loc.slice(siteRoot.length).replace(/^\/+/, '');
  return rel ? join(distDir, ...rel.split('/'), 'index.html') : join(distDir, 'index.html');
};
const fileSet = new Set();
function walk(dir) {
  for (const f of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, f.name);
    if (f.isDirectory()) walk(p);
    else if (f.name === 'index.html') fileSet.add(p);
  }
}
walk(distDir);
const locSet = new Set(sitemapUrls.map((u) => locToFile(u.loc)).concat(join(distDir, 'index.html')));

const orphanFiles = [...fileSet].filter((f) => !locSet.has(f));
const missingFiles = [...locSet].filter((f) => !fileSet.has(f));
for (const f of orphanFiles) problems.push(`文件存在但 sitemap 缺 URL：${f}`);
for (const f of missingFiles) problems.push(`sitemap 有 URL 但文件缺失：${f}`);

console.log(`[prerender] 生成 HTML ${htmlCount} 份（中文 ${zhCount} + 英文 ${enCount} + 首页 1）`);
console.log(`[prerender] sitemap URL ${entries.length} 条`);
if (problems.length) {
  console.error('[prerender] 校验未通过：');
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}
console.log('[prerender] 校验通过');
