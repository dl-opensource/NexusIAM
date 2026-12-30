import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import { authApi, type BrandConfig, type LoginOptions, type LoginPageConfig } from '@/api/auth';
import { primeLoginPageCache } from '@/hooks/useLoginPage';

const DEFAULT_BRAND: BrandConfig = {
  platformName: 'NexusIAM',
  shortName: 'NexusIAM',
  colorScheme: 'LIGHT',
  primaryColor: '#111111',
  borderRadius: 2,
};

interface BrandValue {
  brand: BrandConfig;
  loginPage: LoginPageConfig;
  locales: string[];
  /**
   * 后端按域名解析出的租户编码。
   *
   * /sso/** 在 TenantResolveFilter 里是 tenantBypass，不看 Host，
   * 所以登录页调用匿名联邦端点时必须把它显式带上。
   */
  tenantCode?: string;
  /** 同上，租户 ID；联邦与公开接口需要显式指定租户时用 */
  tenantId?: number;
  loading: boolean;
  reload: () => Promise<void>;
}

const BrandContext = createContext<BrandValue | null>(null);

/**
 * 品牌上下文：整个前端的平台名、Logo、主题色、CSS 变量都来自后端 /auth/login-options，
 * 前端不写死任何品牌信息，这样多租户按域名隔离品牌时同一份构建产物即可服务所有租户。
 *
 * 后端不可达时退回 DEFAULT_BRAND，登录页至少要能把表单渲染出来并显示真实错误，
 * 而不是一片空白。
 */
export function BrandProvider({ children }: { children: ReactNode }) {
  const [options, setOptions] = useState<LoginOptions | null>(null);
  const [loading, setLoading] = useState(true);

  const reload = useCallback(async () => {
    setLoading(true);
    try {
      const next = await authApi.loginOptions('LOGIN');
      setOptions(next);
      primeLoginPageCache('LOGIN', next);
    } catch {
      setOptions(null);
      primeLoginPageCache('LOGIN', null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  const brand = options?.brand ?? DEFAULT_BRAND;

  useEffect(() => {
    /*
     * 这里不设 document.title。
     *
     * 之前写的是「${platformName} 控制台」，而 BrandProvider 把门户路由（/login、/register）
     * 也包在里面，于是终端用户在登录页的标签页上看到的是「某某公司 控制台」——
     * 而品牌配置页自己的说明写着「平台名称会出现在登录门户…」。标题归两个各自的使用方写：
     * 控制台在 ConsoleLayout，门户在 usePortalPage。
     */
    if (brand.faviconUrl) {
      setFavicon(brand.faviconUrl);
    }
    const root = document.documentElement;
    const applied: string[] = [];
    Object.entries(brand.cssVariables ?? {}).forEach(([name, value]) => {
      if (!name || value == null) {
        return;
      }
      const property = name.startsWith('--') ? name : `--${name}`;
      root.style.setProperty(property, value);
      applied.push(property);
    });
    return () => {
      applied.forEach((property) => root.style.removeProperty(property));
    };
  }, [brand]);

  const value = useMemo<BrandValue>(
    () => ({
      brand,
      loginPage: options?.loginPage ?? {},
      locales: options?.locales ?? [],
      tenantCode: options?.tenantCode,
      tenantId: options?.tenantId,
      loading,
      reload,
    }),
    [brand, options, loading, reload],
  );

  return <BrandContext.Provider value={value}>{children}</BrandContext.Provider>;
}

function setFavicon(url: string) {
  let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]');
  if (!link) {
    link = document.createElement('link');
    link.rel = 'icon';
    document.head.appendChild(link);
  }
  link.href = url;
}

export function useBrand(): BrandValue {
  const context = useContext(BrandContext);
  if (!context) {
    throw new Error('useBrand 必须在 BrandProvider 内部使用');
  }
  return context;
}
