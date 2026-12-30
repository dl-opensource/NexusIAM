import { useCallback, useEffect, useState } from 'react';
import { get, reasonOf } from './client';

/**
 * 后端 {@code com.nexusiam.meta.IamFieldOption}：一处「IAM 字段」下拉框里的一行。
 *
 * 全项目有十几处要让管理员指名一个 IAM 自己的字段（注册页字段、同步器 IAM 侧字段、
 * SAML/CAS 属性释放、上游 IdP 属性映射、CSV 导入表头……），不能用自由文本框：
 * 后端各处的词表互不一致，拼错名字的后果也各不相同：SAML 在保存时就拒绝，CAS 保存得过、
 * 运行时静默丢弃，上游 IdP 只留一行 debug 日志，同步器把它当扩展属性键、最后报
 * 「未定义的扩展字段」，CSV 导入则每一行都失败。
 *
 * 候选统一由 {@code GET /api/v1/meta/iam-fields} 下发，由后端各消费方自己的
 * {@code IamFieldProvider} 生成 —— 也就是「下拉框里能选的」与「代码里认得的」是同一份清单。
 */
export interface IamFieldOption {
  /** 提交给后端的字段名。custom 为 true 时它就是 nxi_user_attr_schema.field_key。 */
  name: string;
  /** 中文名。 */
  label: string;
  /** 分组名，下拉框按它分段。 */
  group: string;
  /** text / email / mobile / date / number / boolean / select / textarea / list */
  type: string;
  /** 这个字段在该用途下的具体含义与落点，可能为 null。 */
  hint?: string | null;
  /** true = 租户自己定义的扩展属性；false = nxi_user 的基础列。 */
  custom: boolean;
}

/**
 * usage 取值，与后端各 {@code IamFieldProvider.usage()} 一一对应。
 *
 * 写成常量而不是让各页面传裸字符串：usage 拼错时后端返回「未知的字段用途」，
 * 页面上表现为一个空下拉框，而空下拉框最容易被理解为「该租户没有可配字段」。
 */
export const IamFieldUsage = {
  /** 「品牌与登录体验 → 登录页配置 → 注册页 → 注册字段」的字段名 */
  register: 'register',
  /** 身份源 → 字段映射的 IAM 侧 */
  syncTarget: 'syncTarget',
  /**
   * 身份源 → 反向推送 → 「IAM 字段 → 目标列」映射的 IAM 侧。
   *
   * 与 syncTarget 是两份不同的词表，不能混用：反向推送认得的字段集合是后端
   * {@code DatabasePushPlan.PUSH_FIELDS}，它含 syncTarget 没有的 orgExternalIds，
   * 又不含 syncTarget 才有的 primaryOrgId 与 attributes（整体并入）。
   * 用错清单的后果是下拉框里出现保存时必定被拒绝的名字 —— 比不给下拉框更糟。
   */
  syncPushSource: 'syncPushSource',
  /**
   * 身份源 → 反向推送 → 组织 / 用户组织关系 / 角色 / 权限点 / 角色权限关系 五块的 IAM 侧。
   *
   * 与 syncPushSource 一样是六份彼此独立的词表（后端 {@code OutboundFields}），一份对一个对象类型：
   * 组织有 parentCode 而没有 username，角色权限关系连一个可推的 ID 都没有。串用任何两份的后果
   * 都是下拉框里出现保存时必定被拒的名字。
   */
  syncPushOrg: 'syncPushOrg',
  syncPushUserOrg: 'syncPushUserOrg',
  syncPushRole: 'syncPushRole',
  syncPushPermission: 'syncPushPermission',
  syncPushRolePermission: 'syncPushRolePermission',
  /** 身份源 → config.matchKeys 的匹配键 */
  matchKey: 'matchKey',
  /** 身份源 → mergeFields（同步时哪些列以上游为准） */
  mergeField: 'mergeField',
  /** 用户 → 导入 的 CSV 表头 */
  csvImport: 'csvImport',
  /** SAML SP → 属性释放 */
  samlAttribute: 'samlAttribute',
  /** CAS 服务 → 属性释放 */
  casAttribute: 'casAttribute',
  /** 上游 IdP → 属性映射的 IAM 侧 */
  upstreamTarget: 'upstreamTarget',
  /** 代理路由 → header_mappings 的取值字段（主体字段码）；头名本身是自由文本，不在该词表内 */
  proxyHeader: 'proxyHeader',
  /** 消息模板 → 可用占位符 */
  templateVar: 'templateVar',
} as const;

export type IamFieldUsageValue = (typeof IamFieldUsage)[keyof typeof IamFieldUsage];

export async function getIamFields(usage: IamFieldUsageValue | string): Promise<IamFieldOption[]> {
  // silent：失败原因由 useIamFields 就地渲染成一句中文。
  // 同一页面并排多个下拉框时，使用全局 toast 会重复弹出相同的错误。
  const options = await get<IamFieldOption[]>('/api/v1/meta/iam-fields', { usage }, { silent: true });
  return Array.isArray(options) ? options : [];
}

export interface UseIamFieldsResult {
  options: IamFieldOption[];
  /** 按 group 分段，可直接用作 antd Select 的 options。 */
  grouped: FieldSelectGroup[];
  loading: boolean;
  /** 请求失败的原因；非空时 options 必然为空，页面必须显示该原因而不是渲染空下拉框。 */
  error: string | null;
  reload: () => void;
}

/**
 * 取一个用途的候选清单。
 *
 * 刻意不做跨渲染的模块级缓存：该清单含租户自定义属性，管理员刚在
 * 「身份管理 → 扩展属性」里加了一个字段、转头去配注册页，缓存就会让他以为没加成功。
 * 重复请求由 client.ts 的并发 GET 合并挡住（同一个页面上几个下拉框同时挂载只发一次），
 * 换页重拉的代价是一个几 KB 的 GET，换来的是永远不会读到过期词表。
 */
export function useIamFields(usage: IamFieldUsageValue | string): UseIamFieldsResult {
  const [options, setOptions] = useState<IamFieldOption[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    getIamFields(usage).then(
      (list) => {
        if (cancelled) {
          return;
        }
        setOptions(list);
        setError(null);
        setLoading(false);
      },
      (cause: unknown) => {
        if (cancelled) {
          return;
        }
        setOptions([]);
        setError(reasonOf(cause));
        setLoading(false);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [usage, nonce]);

  const reload = useCallback(() => setNonce((value) => value + 1), []);
  return { options, grouped: toGroupedOptions(options), loading, error, reload };
}

export interface FieldSelectOption {
  label: string;
  value: string;
  /** 原生 title，鼠标停在候选行上就能看到 hint。 */
  title?: string;
  option: IamFieldOption;
}

export interface FieldSelectGroup {
  label: string;
  options: FieldSelectOption[];
}

/**
 * 按 group 分段，顺序照后端给的顺序。
 *
 * label 只放中文名：选中之后输入框里显示的就是它，带上字段名会把框撑得很挤。
 * 字段名放在 title 里，需要「显示名 + 字段名 + 落点」三行的地方用
 * {@link IamFieldSelect} 的 optionRender。
 */
export function toGroupedOptions(options: IamFieldOption[]): FieldSelectGroup[] {
  const groups: FieldSelectGroup[] = [];
  const indexOf = new Map<string, number>();
  options.forEach((option) => {
    const group = option.group || '其他';
    let at = indexOf.get(group);
    if (at === undefined) {
      at = groups.length;
      indexOf.set(group, at);
      groups.push({ label: group, options: [] });
    }
    groups[at].options.push({
      label: option.label || option.name,
      value: option.name,
      title: option.hint ?? undefined,
      option,
    });
  });
  return groups;
}

export function findIamField(options: IamFieldOption[], name?: string | null): IamFieldOption | undefined {
  if (!name) {
    return undefined;
  }
  return options.find((option) => option.name === name);
}

/** 一个字段落点的中文说明：有 hint 用 hint，没有就退到「分组 · 类型」。 */
export function describeIamField(option?: IamFieldOption | null): string {
  if (!option) {
    return '';
  }
  if (option.hint) {
    return option.hint;
  }
  return `${option.group} · ${option.type}`;
}
