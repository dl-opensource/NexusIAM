/**
 * 路由（双模式：真实路径优先，兼容已发布的 hash 链接）。
 *
 * 历史上这里是纯 hash 路由：`#/start/concepts`、`useRoute` 只听 `hashchange`。为了让搜索引擎
 * 能沿真实 URL 收录每一篇文档，站点改成「真实路径为主、hash 为辅」：
 *
 * - 真实路径模式：地址形如 `/start/overview/`（英文 `/en/start/overview/`）。路径来自
 *   `location.pathname`，页内锚点放在 `location.hash`（`#租户`）。这是预渲染产物实际服务的方式。
 * - legacy hash 模式：README 与大量文档里写着 `https://doc.nxi.devloom.cn/#/start/quickstart`，
 *   这条链接必须继续可用。只要 `location.hash` 呈旧形（以 `#/` 起始，或在真实路径为空时以
 *   `#`+slug 起始），就退回旧的 `parseHash` 语义解析 path 与 anchor。
 *
 * 页内锚点写成 `#/start/concepts#租户`（旧）或 `/start/concepts/#租户`（新）：标题 id 保留
 * 中日韩字符，只能由路由解码（`decodeURIComponent`），调用方不要自己切 `location.hash`。
 *
 * `routeHref` 会输出与「当前所处模式」一致的链接：真实路径模式下产出按当前目录深度算好
 * `../` 前缀的相对 URL（因为 vite `base: './'`，且站点可能被挂到子路径），legacy 模式下仍产
 * 出 `#/...`。这样静态页里的内链是真实路径、爬虫可沿链接发现其他页，而老 hash 用户也不会被
 * 突然丢进真实路径导航。语言前缀 `/en/` 由 `routeHref` 依据当前地址是否英文自动保留。
 */
import { useEffect, useState } from 'react';

export interface Route {
  /** 形如 `start/concepts`；空串表示首页。不含语言前缀。 */
  path: string;
  anchor?: string;
}

/** 归一化 vite base：只有以 '/' 起始的绝对 base 才是可剥离的部署前缀；'./' 返回空串。 */
export function appBase(): string {
  const base = (import.meta.env.BASE_URL || '').trim();
  if (base.length > 1 && base.startsWith('/')) return base.endsWith('/') ? base : `${base}/`;
  return '';
}

/** 去掉 base、可选结尾的 `index.html` 与首尾斜杠，返回如 `en/start/overview` 的段串。 */
function appPath(pathname: string): string {
  const base = appBase();
  const rel = base && pathname.startsWith(base) ? pathname.slice(base.length) : pathname;
  return rel
    .replace(/index\.html$/, '')
    .replace(/^\/+/, '')
    .replace(/\/+$/, '');
}

/** 把段串拆成语言前缀、路由（不含 `en/`）与目录深度（从站点根数的段数）。 */
export function splitPathToken(token: string): { english: boolean; route: string; depth: number } {
  const segs = token.split('/').filter(Boolean);
  const english = segs[0] === 'en';
  const route = (english ? segs.slice(1) : segs).join('/');
  return { english, route, depth: segs.length };
}

/** 安全解码锚点：标题 id 可能含非 ASCII，遇到非法百分号序列时原样返回而不是抛错。 */
function decodeAnchor(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/**
 * 当前 hash 是否属于旧的 hash 路由。
 * - 以 `#/` 起始：确定是旧路由（本站旧链接一律是 `#/...`）。
 * - 以 `#`+ASCII slug 起始但真实路径为空：视为无斜杠的旧路由。
 * - 真实路径非空时，`#xxx` 是页内锚点，不是路由。
 */
function isLegacyHash(hash: string, token: string): boolean {
  if (!hash || hash === '#') return false;
  if (hash.startsWith('#/')) return true;
  if (token) return false;
  return /^#[a-z0-9]/i.test(hash);
}

/** 旧的 hash 解析：`#/start/concepts#租户` → `{ path:'start/concepts', anchor:'租户' }`。 */
export function parseHash(hash: string): Route {
  const raw = hash.replace(/^#/, '').replace(/^\//, '');
  const [path, anchor] = raw.split('#');
  return { path: path || '', anchor: decodeAnchor(anchor) };
}

/** 综合 `hash` 与 `pathname` 解析当前路由（真实路径模式下会剥掉 `en/` 语言前缀）。 */
export function parseLocation(): Route {
  const hash = window.location.hash;
  const token = appPath(window.location.pathname);
  if (isLegacyHash(hash, token)) return parseHash(hash);
  const { route } = splitPathToken(token);
  return { path: route, anchor: hash.startsWith('#') ? decodeAnchor(hash.slice(1)) : undefined };
}

/** 生成指向某路由的链接：真实路径模式输出按当前深度计算的相对 URL，legacy 保持 `#/...`。 */
export function routeHref(path: string, anchor?: string): string {
  const hash = window.location.hash;
  const token = appPath(window.location.pathname);
  if (isLegacyHash(hash, token)) {
    return `#/${path}${anchor ? `#${encodeURIComponent(anchor)}` : ''}`;
  }
  const { english, depth } = splitPathToken(token);
  const up = '../'.repeat(depth);
  // 首页没有英文档：指向首页时不套 `en/`；否则在英文页里链到其它页保持英文前缀。
  const target = path ? (english ? `en/${path}` : path) : '';
  const href = target ? `${up}${target}/` : up || './';
  return anchor ? `${href}#${encodeURIComponent(anchor)}` : href;
}

/**
 * 从 URL 推导本次加载的强制语言。
 *
 * 仅在真实路径模式下生效：pathname 落在 `/en/` 下 → `'en-US'`；否则返回 `null`，交给
 * `localStorage` / `navigator` 决定。返回 `null`（而不是 `'zh-CN'`）是关键——它保证访问英文
 * 路径只是「本次强制」，不会污染用户的语言偏好，也不会在中文路径下覆盖已有偏好。
 */
export function pathLang(): 'zh-CN' | 'en-US' | null {
  const hash = window.location.hash;
  const token = appPath(window.location.pathname);
  if (isLegacyHash(hash, token)) return null;
  return splitPathToken(token).english ? 'en-US' : null;
}

/**
 * 应用内切换语言时同步改写真实路径的 `/en/` 前缀（保持路由与锚点不变），使 URL 与内容同语言。
 *
 * legacy hash 模式下语言不进 URL，这里直接返回，维持旧行为。用 `replaceState` 而非 `pushState`：
 * 语言前缀不该制造额外的前进/后退步骤。
 */
export function syncLangPath(lang: 'zh-CN' | 'en-US'): void {
  const hash = window.location.hash;
  const token = appPath(window.location.pathname);
  if (isLegacyHash(hash, token)) return;
  const { english, route } = splitPathToken(token);
  if (english === (lang === 'en-US')) return;
  const segs = route ? route.split('/') : [];
  if (lang === 'en-US') segs.unshift('en');
  const base = appBase() || '/';
  const lead = base.endsWith('/') ? base : `${base}/`;
  const next = segs.length ? `${lead}${segs.join('/')}/` : lead;
  window.history.replaceState(null, '', `${next}${hash || ''}`);
}

/**
 * 编程式导航。
 * - legacy：与旧实现一致，改 `location.hash` 靠 `hashchange` 驱动；同址仅换锚点时手动派发事件，
 *   保证点击目录仍然生效。
 * - 真实路径：`history.pushState` 不会触发任何路由事件，因此统一手动派发 `popstate`，让
 *   `useRoute` 重解析并驱动页面滚动/重绘。
 */
export function navigate(path: string, anchor?: string): void {
  const href = routeHref(path, anchor);
  if (href.startsWith('#')) {
    if (window.location.hash === href) {
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    } else {
      window.location.hash = href;
    }
    return;
  }
  const target = new URL(href, document.baseURI || window.location.href);
  window.history.pushState(null, '', target);
  window.dispatchEvent(new PopStateEvent('popstate'));
}

export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseLocation());

  useEffect(() => {
    const onChange = () => setRoute(parseLocation());
    window.addEventListener('hashchange', onChange);
    window.addEventListener('popstate', onChange);
    return () => {
      window.removeEventListener('hashchange', onChange);
      window.removeEventListener('popstate', onChange);
    };
  }, []);

  return route;
}
