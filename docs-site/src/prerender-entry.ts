/**
 * 预渲染用的 SSR 入口。
 *
 * 只 import 无副作用的纯逻辑模块，把「渲染一篇文档所需的最小取值面」集中导出给
 * `scripts/prerender.mjs`：内容索引、渲染函数、链接生成、界面文案与站点常量。刻意不 import
 * `App.tsx` / `main.tsx` / `track.ts` / `theme.ts`，避免把 React 挂载、埋点、主题写盘等浏览器
 * 副作用带进 Node。
 *
 * 注意：`i18n.ts` 顶层会执行 `applyLang(currentLang())`，`currentLang()` 会读
 * `window/location/navigator`——因此运行本 bundle 前必须先准备好 DOM 全局（见 prerender.mjs 用
 * jsdom 注入 window/document/navigator）。这些引用都在函数体内，只要调用前全局就位就不会炸。
 */
import { PAGE_COUNT, PAGES, TRANSLATED_COUNT, GITHUB_FILE_BASE, contentOf, dirOf, hasVariant, titleOf } from './content';
import { renderDoc } from './markdown';
import { parseHash, parseLocation, pathLang, routeHref } from './router';
import { UI, groupLabel, pageTitle, type Lang } from './i18n';
import { NAV, SITE } from './manifest';

export {
  PAGE_COUNT,
  PAGES,
  TRANSLATED_COUNT,
  GITHUB_FILE_BASE,
  contentOf,
  dirOf,
  hasVariant,
  titleOf,
  renderDoc,
  parseHash,
  parseLocation,
  pathLang,
  routeHref,
  UI,
  groupLabel,
  pageTitle,
  NAV,
  SITE,
};
export type { Lang };
