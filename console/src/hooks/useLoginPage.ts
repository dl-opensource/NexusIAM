import { useCallback, useEffect, useState } from 'react';
import { authApi, type LoginPageType, type LoginOptions } from '@/api/auth';

/**
 * 按页面类型缓存的配置。
 *
 * 门户的登录、注册、找回密码、二段认证各自是一份独立发布的配置（后端 PAGE_TYPES 五种），
 * 但 BrandProvider 只取 LOGIN 配置并驱动全站主题。其余页面类型在访问时才需要，
 * 因此按类型各取一次并缓存：同一类型在多个组件中使用时不会重复请求，
 * 用户在同一次会话内来回切换步骤也不会反复请求后端。
 */
const cache = new Map<LoginPageType, LoginOptions>();
const inflight = new Map<LoginPageType, Promise<LoginOptions | null>>();

function load(pageType: LoginPageType): Promise<LoginOptions | null> {
  const pending = inflight.get(pageType);
  if (pending) {
    return pending;
  }
  const promise = authApi
    .loginOptions(pageType)
    .then((options) => {
      cache.set(pageType, options);
      return options;
    })
    .catch(() => {
      // 配置获取失败不能使页面白屏：调用方会退回内置默认文案
      cache.delete(pageType);
      return null;
    })
    .finally(() => inflight.delete(pageType));
  inflight.set(pageType, promise);
  return promise;
}

export interface LoginPageState {
  options: LoginOptions | null;
  loading: boolean;
  reload: () => Promise<void>;
}

/**
 * 由 BrandProvider 将其已取得的 LOGIN 配置写入缓存。
 *
 * 登录页既使用 useBrand（主题、品牌），也可能使用 useLoginPage('LOGIN')；
 * 预热后后者直接命中缓存，不再发出相同的请求。
 */
export function primeLoginPageCache(pageType: LoginPageType, options: LoginOptions | null) {
  if (options) {
    cache.set(pageType, options);
  } else {
    cache.delete(pageType);
  }
}

/**
 * 取某个门户页面类型的渲染契约。
 *
 * LOGIN 配置由 BrandProvider 在启动时取得并预热缓存，这里直接命中；
 * 即使预热尚未完成，参数一致的并发 GET 也会被 api/client.ts 合并为一次请求。
 */
export function useLoginPage(pageType: LoginPageType): LoginPageState {
  const [options, setOptions] = useState<LoginOptions | null>(() => cache.get(pageType) ?? null);
  const [loading, setLoading] = useState<boolean>(() => !cache.has(pageType));

  const reload = useCallback(async () => {
    setLoading(true);
    setOptions(await load(pageType));
    setLoading(false);
  }, [pageType]);

  useEffect(() => {
    let active = true;
    const cached = cache.get(pageType);
    if (cached) {
      setOptions(cached);
      setLoading(false);
      return () => {
        active = false;
      };
    }
    void load(pageType).then((result) => {
      if (active) {
        setOptions(result);
        setLoading(false);
      }
    });
    return () => {
      active = false;
    };
  }, [pageType]);

  return { options, loading, reload };
}

/**
 * 按语言取控制台里配置的文案覆盖。
 *
 * 后端把 `{locale:{key:value}}` 扁平化成 `"locale.key" -> value`，这里再按当前语言收拢回一张表，
 * 供门户的 t() 优先取用；没配到的键由调用方回退到内置中文。
 */
export function i18nOverridesFor(
  i18n: Record<string, string> | undefined,
  locale: string | undefined,
): Record<string, string> {
  if (!i18n || !locale) {
    return {};
  }
  const prefix = `${locale}.`;
  const result: Record<string, string> = {};
  Object.entries(i18n).forEach(([key, value]) => {
    if (key.startsWith(prefix) && value != null) {
      result[key.slice(prefix.length)] = value;
    }
  });
  return result;
}
