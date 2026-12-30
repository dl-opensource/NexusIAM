/**
 * 路由。
 *
 * 用 hash 路由而不是 History API：文档站是纯静态产物，可能被挂在任意子路径或对象存储下，
 * 深链接不需要服务端回退规则。`nginx.conf` 里的 SPA 回退只是兜底。
 *
 * 页内锚点写成 `#/start/concepts#租户`：浏览器只把第一个 `#` 当片段分隔符，
 * 后半段留在 location.hash 内，因此既能分享小节链接，又不会破坏路由。
 */
import { useEffect, useState } from 'react';

export interface Route {
  /** 形如 `start/concepts`；空串表示首页。 */
  path: string;
  anchor?: string;
}

export function parseHash(hash: string): Route {
  const raw = hash.replace(/^#/, '').replace(/^\//, '');
  const [path, anchor] = raw.split('#');
  return { path: path || '', anchor: anchor ? decodeURIComponent(anchor) : undefined };
}

export function routeHref(path: string, anchor?: string): string {
  return `#/${path}${anchor ? `#${encodeURIComponent(anchor)}` : ''}`;
}

export function navigate(path: string, anchor?: string): void {
  const next = routeHref(path, anchor);
  if (window.location.hash === next) {
    window.dispatchEvent(new HashChangeEvent('hashchange'));
    return;
  }
  window.location.hash = next;
}

export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseHash(window.location.hash));

  useEffect(() => {
    const onChange = () => setRoute(parseHash(window.location.hash));
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);

  return route;
}
