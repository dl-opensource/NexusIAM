/**
 * 页面浏览计数。
 *
 * 只发一个 `/_e` 请求，`nginx.conf` 的 track location 把它记进访问日志后直接回 204，
 * 站点不接第三方分析服务，也不落任何用户标识。带 `limit_req` 兜底，刷不动日志。
 *
 * 来源参数（utm_source / utm_medium）在首次进入时读一次并留在 sessionStorage，
 * 后续浏览都归到同一条来源上。
 */

const ENDPOINT = '/_e';
let source = '';
let medium = '';

try {
  const params = new URLSearchParams(window.location.search);
  const stored = window.sessionStorage;
  source = params.get('utm_source') || stored.getItem('nx.us') || '';
  medium = params.get('utm_medium') || stored.getItem('nx.um') || '';
  if (source) stored.setItem('nx.us', source);
  if (medium) stored.setItem('nx.um', medium);
} catch {
  source = '';
  medium = '';
}

function send(query: string): void {
  const legacy = (window as Window & { doNotTrack?: string }).doNotTrack;
  if (navigator.doNotTrack === '1' || legacy === '1') return;
  const url = `${ENDPOINT}?${query}`;
  try {
    if (!navigator.sendBeacon(url)) {
      const img = new Image(1, 1);
      img.src = url;
    }
  } catch {
    /* 计数失败不影响阅读 */
  }
}

/** 记录一次页面浏览。`p` 为路由，首页传 `home`。 */
export function trackPageView(path: string): void {
  const parts = [`e=pv`, `p=${encodeURIComponent(path || 'home')}`, `r=${encodeURIComponent(document.referrer || '')}`];
  if (source) parts.push(`us=${encodeURIComponent(source)}`);
  if (medium) parts.push(`um=${encodeURIComponent(medium)}`);
  send(parts.join('&'));
}
