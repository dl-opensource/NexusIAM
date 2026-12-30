import type { ReactNode } from 'react';

export interface AppRoute {
  /** 绝对路径，菜单与 URL 保持一致 */
  path: string;
  /** 菜单名 */
  title: string;
  /** 菜单分组名；缺省表示顶层菜单项 */
  group?: string;
  /** 分组在侧边栏中的位置，同组取成员的最小值 */
  groupOrder?: number;
  /** 分组图标，由该组任一成员声明即可，同组重复声明取第一个非空值 */
  groupIcon?: ReactNode;
  /** 组内位置 */
  order?: number;
  icon?: ReactNode;
  /** 需要的权限码，形如 <module>:<action>，必须与后端 BuiltInCatalog 一致 */
  permission?: string;
  /** 页面元素，模块文件里用 React.lazy 包装 */
  element: ReactNode;
  /** 可访问但不出现在菜单，如详情/编辑页 */
  hideInMenu?: boolean;
}
