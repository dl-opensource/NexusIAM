import type { AppRoute } from './types';

export type { AppRoute } from './types';

/**
 * 路由表：自动汇集 ./modules 下的所有模块文件。
 *
 * 每个业务模块自己维护一个文件、default 导出 AppRoute[]，新增页面不需要修改任何共享文件，
 * 多人并行开发时不会在同一份路由表上冲突。glob 是 eager 的，但模块文件里只放 React.lazy
 * 包装，页面代码本身仍然按需加载。
 */
const modules = import.meta.glob<{ default: AppRoute[] }>(['./modules/*.ts', './modules/*.tsx'], {
  eager: true,
});

export const appRoutes: AppRoute[] = Object.values(modules).flatMap((mod) => mod.default);
