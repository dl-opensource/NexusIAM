import { useSyncExternalStore } from 'react';
import {
  getTenantResolution,
  subscribeTenantResolution,
  type TenantResolution,
} from '@/utils/tenant';

/**
 * 订阅后端回显的租户解析结果。
 *
 * <p>用 {@code useSyncExternalStore} 而不是 useState + 自定义事件：回显是 axios 拦截器
 * 在 React 之外记下的，而 store 的快照是不可变对象且只在内容真的变化时换引用，
 * 订阅者因此天然只在该重渲染时重渲染。手写一套 useState 桥接要自己处理
 * 「订阅前就已经变了」的竞态，而这个 hook 由 React 保证。</p>
 *
 * <p>第三个参数（服务端快照）与客户端同一个：本项目没有 SSR，
 * 但把它填上可以让 React 在任何预渲染路径下都不至于抛「missing getServerSnapshot」。</p>
 */
export function useTenantResolution(): TenantResolution {
  return useSyncExternalStore(subscribeTenantResolution, getTenantResolution, getTenantResolution);
}
