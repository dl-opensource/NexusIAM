import { useCallback, useEffect, useMemo, useState } from 'react';

/**
 * 多标签页：打开过的页面集合。
 *
 * <p><b>这里没有 keep-alive。</b>React 原生不提供页面缓存，标签只是「历史路径的快捷入口」：
 * 点回去会重新挂载、重新拉数据，页面内未保存的表单状态会丢。实现页面缓存需要引入第三方
 * 缓存库并把 55 个页面都改成可冻结语义，代价远超这一条栏目的价值，因此不做。
 * 这一限制同时声明在偏好面板里，避免用户预期「切回来还在」。</p>
 *
 * <p>做成 hook 而不是 Context：只有外壳一个消费方。少一层 Provider 就少一个「忘了包」的
 * 运行时错误，而真值仍然只有一处。</p>
 *
 * <p>存的只有路径：标题由路由表给。把标题也存下来会产生两处真值 —— 路由表改名后旧标签
 * 仍显示旧标题。持久化回来的路径若已不在路由表上（页面下线），读取时丢弃。</p>
 */
const STORAGE_KEY = 'nexusiam.console.tabs';

export interface ConsoleTab {
  /** 真实路径（不含租户 basename），也是唯一键 */
  path: string;
  title: string;
}

export interface ConsoleTabsValue {
  tabs: ConsoleTab[];
  /** 记录一次访问；已存在则原位保留，只把可能改过的标题带上 */
  remember: (tab: ConsoleTab) => void;
  /** 关掉一张标签；返回应当跳到哪张（只有关掉的是当前页时调用方才需要跳转） */
  close: (path: string) => string | undefined;
  closeOthers: (path: string) => void;
  closeAll: () => void;
}

export interface ConsoleTabsOptions {
  /** 刷新后是否还记得打开过的标签 */
  persist: boolean;
  /** 同时最多留几张，超出从最早的那张开始淘汰 */
  max: number;
  /** 把路径解析成可显示的标题；解析不到返回 null，持久化的无效路径由其过滤 */
  resolve: (path: string) => ConsoleTab | null;
}

export function useConsoleTabs({ persist, max, resolve }: ConsoleTabsOptions): ConsoleTabsValue {
  const [tabs, setTabs] = useState<ConsoleTab[]>(() => (persist ? readStored(resolve) : []));

  const remember = useCallback(
    (tab: ConsoleTab) => {
      setTabs((current) => {
        const index = current.findIndex((item) => item.path === tab.path);
        /*
         * 同一页重复进入、标题也没变时直接回原数组：返一个新引用会让「依赖 tabs 的 effect」再跑
         * 一次，而那个 effect 又会调 remember——不拦住就是自激重渲染。
         */
        if (index >= 0 && current[index].title === tab.title) {
          return current;
        }
        const next = index >= 0
          ? current.map((item) => (item.path === tab.path ? { ...item, title: tab.title } : item))
          : [...current, tab];
        // 淘汰只看左边：刚点开的这一页正好是最后一张，永远不会被自己挤掉
        return next.slice(Math.max(0, next.length - Math.max(1, max)));
      });
    },
    [max],
  );

  /*
   * 这里用当前 state 直算而不用 setTabs 的函数式更新：updater 在 React 18 里要到渲染阶段才跑，
   * 把「下一个该跳到哪张标签」写在 updater 里再同步 return，调用方接到的永远是 undefined，
   * 关掉当前标签时就会停在一张已经被删掉的页面上。标签栏只有这一处写入方，直读可控。
   */
  const close = useCallback<ConsoleTabsValue['close']>(
    (path) => {
      const index = tabs.findIndex((item) => item.path === path);
      if (index < 0) {
        return undefined;
      }
      const next = tabs.filter((item) => item.path !== path);
      setTabs(next);
      return next[Math.max(0, index - 1)]?.path;
    },
    [tabs],
  );

  const closeOthers = useCallback((path: string) => {
    setTabs((current) => current.filter((item) => item.path === path));
  }, []);

  const closeAll = useCallback(() => setTabs([]), []);

  // persist 关闭时立即清除已存储的值，否则「不留标签」的意图会在下次刷新时被旧数据破坏
  useEffect(() => {
    if (!persist) {
      try {
        localStorage.removeItem(STORAGE_KEY);
      } catch {
        // 删不掉只是本次会话之外还记得，不影响任何功能
      }
      return;
    }
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(tabs.map((tab) => tab.path)));
    } catch {
      // 隐私模式下写会抛：本次会话内仍然可用
    }
  }, [persist, tabs]);

  return useMemo(() => ({ tabs, remember, close, closeOthers, closeAll }), [
    tabs, remember, close, closeOthers, closeAll,
  ]);
}

function readStored(resolve: ConsoleTabsOptions['resolve']): ConsoleTab[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    const parsed: unknown = raw ? JSON.parse(raw) : [];
    if (!Array.isArray(parsed)) {
      return [];
    }
    const restored: ConsoleTab[] = [];
    parsed.forEach((item) => {
      if (typeof item !== 'string') {
        return;
      }
      const tab = resolve(item);
      if (tab) {
        restored.push(tab);
      }
    });
    return restored;
  } catch {
    return [];
  }
}
