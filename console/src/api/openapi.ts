import { get, put } from '@/api/client';

/**
 * 开放 API 的前端契约。
 *
 * 这里刻意只抄后端 VO 里「页面真正渲染得到」的字段：文档页与授权页都不参与接口定义的编辑，
 * 复制整份 DTO 会引入随后端漂移且无人核对的重复声明。
 */

/** com.nexusiam.openapi.vo.OpenApiDocVO.ParamVO */
export interface OpenApiParam {
  name: string;
  type?: string | null;
  required?: boolean | null;
  description?: string | null;
  example?: string | null;
}

/** com.nexusiam.openapi.vo.OpenApiDocVO.OperationVO：一条出厂开放接口 */
export interface OpenApiOperationDoc {
  code: string;
  name: string;
  description?: string | null;
  method: string;
  /** 完整路径，已含 /open/v1 前缀 */
  path: string;
  /** 调用方应用必须被授予的权限码；为空表示认证即可调用 */
  permission?: string | null;
  pathVariables: OpenApiParam[];
  parameters: OpenApiParam[];
  body: OpenApiParam[];
  /** 请求体 JSON 示例（字符串），无请求体时为空 */
  bodyExample?: string | null;
}

export interface OpenApiDocGroup {
  name: string;
  operations: OpenApiOperationDoc[];
}

/** com.nexusiam.openapi.vo.OpenApiDocVO.CustomVO：本租户自定义接口的只读说明 */
export interface OpenApiCustomDoc {
  id: number;
  code: string;
  name?: string | null;
  description?: string | null;
  method: string;
  path: string;
  operationCode?: string | null;
  operationName?: string | null;
  permissionCode?: string | null;
  status?: string | null;
  presetParams: OpenApiParam[];
}

/** com.nexusiam.openapi.vo.OpenApiDocVO.ErrorGuideVO：一条「HTTP 状态 → 处置」指引 */
export interface OpenApiErrorGuide {
  status: number;
  /** 响应体 code 字段里会出现的数字 */
  codes: number[];
  /** 什么情况下会返回 */
  meaning: string;
  /** 调用方该做什么 */
  action: string;
}

/** com.nexusiam.openapi.vo.OpenApiDocVO */
export interface OpenApiDoc {
  title: string;
  version: string;
  description?: string | null;
  basePath: string;
  tokenEndpoint?: string | null;
  tenantHeader?: string | null;
  /** 接入步骤，后端按「换令牌 → 授权 → 调用」的顺序给好 */
  authSteps: string[];
  /** 换令牌与自检的命令行样例（域名由后端按 issuer 算好） */
  tokenRequestExample?: string | null;
  /** 认证与授权失败的处置指引，顺序即排查顺序 */
  errorGuides: OpenApiErrorGuide[];
  groups: OpenApiDocGroup[];
  customs: OpenApiCustomDoc[];
}

/** com.nexusiam.openapi.catalog.FactoryApiCatalog.PermissionView */
export interface OpenApiPermissionView {
  code: string;
  group?: string | null;
  /** 该权限码覆盖的接口数量，管理员据此判断这一勾的份量 */
  operations?: number | null;
  /**
   * 只能由平台管理员授予（跨租户目录导出）。
   *
   * 租户管理员无权授予：后端保存时会拒绝。界面须单独列出这些项并禁用，
   * 而不是保留在分组中、点击后被拦截：隐藏或不说明都会被判定为页面故障。
   */
  platformOnly?: boolean | null;
  /** 人工可读的名字；目前只有跨租户项有（它们在界面上脱离了原本的分组标题） */
  name?: string | null;
}

/** com.nexusiam.openapi.vo.OpenApiAppGrantVO */
export interface OpenApiAppGrant {
  appId: number;
  code?: string | null;
  name?: string | null;
  protocol?: string | null;
  status?: string | null;
  clientId?: string | null;
  /** 已授权码；含 * 表示全部 */
  permissionCodes: string[];
  /** 该应用的协议能否用访问令牌调用开放 API（SAML / CAS / PROXY 不行） */
  callable?: boolean | null;
}

/** com.nexusiam.openapi.vo.OpenApiCustomVO：自定义接口管理行 */
export interface OpenApiCustomRow {
  id: number;
  code: string;
  path?: string | null;
  name?: string | null;
  description?: string | null;
  method: string;
  operationCode?: string | null;
  operationName?: string | null;
  /** 预置参数，保存时提交对象，列表回填成 JSON 文本（CrudPage 的 json 字段负责双向转换） */
  presetParams?: Record<string, unknown> | null;
  permissionCode?: string | null;
  sortNo?: number | null;
  status?: string | null;
  createdBy?: string | null;
  createdAt?: string | null;
  updatedAt?: string | null;
}

/** GET /api/v1/open-apis/operations 的一条：自定义接口可绑定的出厂操作 */
export interface OpenApiOperationOption {
  code: string;
  name: string;
  group?: string | null;
  method: string;
  path: string;
  permission?: string | null;
  pathVariables?: string[];
}

/** 文档页数据：出厂操作目录 + 本租户自定义接口。 */
export function loadOpenApiDoc(): Promise<OpenApiDoc> {
  return get<OpenApiDoc>('/api/v1/open-apis/docs');
}

export function loadOpenApiOperations(): Promise<OpenApiOperationOption[]> {
  return get<OpenApiOperationOption[]>('/api/v1/open-apis/operations');
}

export function loadOpenApiPermissions(): Promise<OpenApiPermissionView[]> {
  return get<OpenApiPermissionView[]>('/api/v1/open-apis/permissions');
}

export function loadAppGrants(appId: number): Promise<string[]> {
  return get<string[]>(`/api/v1/open-apis/apps/${appId}/grants`);
}

export function saveAppGrants(appId: number, permissionCodes: string[]): Promise<string[]> {
  return put<string[]>(`/api/v1/open-apis/apps/${appId}/grants`, { permissionCodes });
}
