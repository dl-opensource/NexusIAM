import { type CSSProperties } from 'react';
import { Form, type FormInstance } from 'antd';
import { AgentSelect, GroupSelect, ServiceAccountSelect } from '@/components/EntitySelects';
import { OrgTreeSelect } from '@/components/OrgTreeSelect';
import { NumberFallback } from '@/components/optionSource';
import { PersonSelect } from '@/components/PersonSelect';

/**
 * 监听表单里的一个字符串字段，收窄成 {@code string | undefined}。
 *
 * <p>用它的表单类型都是 {@code Record<string, unknown>}（字段随另一个字段的取值变，
 * 写不出一个静态接口），于是 {@code Form.useWatch} 只能给出 {@code unknown}。
 * 收窄必须发生在某个地方，放在这里就只有一处：调用方拿到的一直是 {@code string | undefined}，
 * 不必各自写一遍 {@code typeof === 'string'}，也不会在某一处忘了写而把 unknown 直接传下去。</p>
 *
 * <p>空串按「未选择」处理，落到数字输入档：它是 tags/清空操作留下的形态，
 * 不是一个类型取值。</p>
 *
 * <p>典型用法是「类型字段决定 ID 字段的取数源」：{@code subjectType → SubjectIdField}、
 * {@code ownerType / delegatorType / delegateType → SubjectIdField}、
 * {@code scopeType → 应用或角色选择器}。</p>
 */
export function useWatchedString(form: FormInstance<Record<string, unknown>>, name: string): string | undefined {
  const watched: unknown = Form.useWatch(name, form);
  return typeof watched === 'string' && watched.trim() !== '' ? watched : undefined;
}

/**
 * 按主体类型切换取数源的选择器。
 *
 * <p>后端 {@code SubjectTypes.SUPPORTED} 是一个封闭的五元集合
 * （USER / GROUP / ORG / SERVICE_ACCOUNT / AGENT，见 {@code SubjectRoleGrantRequest} 上的
 * {@code @Pattern}），因此这五类都能提供可检索到实际数据的控件。</p>
 *
 * <p>五类共用同一份取数与降级口径（{@code optionSource}），每一类只是更换词表，因此都提供远程搜索。
 * 手工抄写 ID 的风险在于授权是写操作，抄错一位即把角色授予了另一个主体。</p>
 *
 * <p>主体类型未选择时仍提供数字输入而不是禁用控件：检索工具条上的主体类型是<b>可选</b>的，
 * 禁用会变成「不先选类型就不能按主体查询」，增加一道不必要的限制。填写 ID 后再选类型也不冲突，
 * 两者是独立的两个字段。</p>
 */
export function SubjectIdField({
  subjectType,
  value,
  onChange,
  style,
  disabled,
  placeholder,
  fallbackHint,
}: {
  subjectType?: string;
  value?: number | null;
  onChange?: (value: number | undefined) => void;
  style?: CSSProperties;
  disabled?: boolean;
  placeholder?: string;
  /**
   * 落到数字输入那一档时显示的说明。默认措辞承诺「选了类型就能按名字搜」，
   * 只有当调用方的类型词表里每一类都有目录时才成立——UEBA 基线的主体类型还包含 IP，
   * 那一类根本没有可搜的实体表，沿用默认措辞会给出无法兑现的承诺。
   */
  fallbackHint?: string;
}) {
  if (subjectType === 'USER') {
    return (
      <PersonSelect
        value={value ?? undefined}
        onChange={onChange}
        disabled={disabled}
        style={style}
        placeholder={placeholder ?? '搜索登录名 / 姓名 / 邮箱'}
      />
    );
  }
  if (subjectType === 'GROUP') {
    return (
      <GroupSelect
        value={value}
        onChange={onChange}
        disabled={disabled}
        style={style}
        placeholder={placeholder ?? '选择用户组'}
      />
    );
  }
  if (subjectType === 'ORG') {
    return (
      <OrgTreeSelect
        value={value}
        onChange={onChange}
        disabled={disabled}
        style={style}
        placeholder={placeholder ?? '选择组织'}
      />
    );
  }
  if (subjectType === 'SERVICE_ACCOUNT') {
    return (
      <ServiceAccountSelect
        value={value}
        onChange={onChange}
        disabled={disabled}
        style={style}
        placeholder={placeholder ?? '选择服务账号'}
      />
    );
  }
  if (subjectType === 'AGENT') {
    return (
      <AgentSelect
        value={value}
        onChange={onChange}
        disabled={disabled}
        style={style}
        placeholder={placeholder ?? '选择 Agent'}
      />
    );
  }
  return (
    <NumberFallback
      value={value}
      onChange={onChange}
      disabled={disabled}
      style={style}
      min={1}
      placeholder={placeholder ?? '主体 ID'}
      hint={fallbackHint ?? ''}
    />
  );
}
