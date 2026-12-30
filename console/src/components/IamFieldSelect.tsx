import { useMemo, type CSSProperties, type ReactNode } from 'react';
import { Button, Select } from 'antd';
import {
  describeIamField,
  useIamFields,
  type FieldSelectGroup,
  type FieldSelectOption,
  type IamFieldUsageValue,
} from '@/api/meta';

/**
 * 「选一个 IAM 字段」的下拉框，全项目十几处共用。
 *
 * 把它抽出来是为了让三件事一次做对，而不是每个页面各写一遍：
 *
 * 1. 候选来自后端该用途自己的 IamFieldProvider，于是「能选的」与「代码认得的」必然是同一份
 *    清单。自由文本框做不到这一点，而拼错名字的后果各处不同，最轻的一种是静默不生效；
 * 2. 加载失败时不把空下拉框留给管理员猜。空列表最容易被读成「这个租户没有可配字段」，
 *    而真相往往是无权限或接口挂了，所以 notFoundContent 会把原因和重试按钮摆出来；
 * 3. 已保存的历史值即使不在当前候选里也照常显示，并单独归到「历史值」一组。升级前的配置里
 *    存着各种拼法，直接让它显示成空白会让管理员以为数据丢了。
 */

interface CommonProps {
  usage: IamFieldUsageValue | string;
  placeholder?: string;
  allowClear?: boolean;
  disabled?: boolean;
  size?: 'small' | 'medium' | 'large';
  style?: CSSProperties;
  /** 多选时收起多余的 tag，避免一行字段名把表单撑高。 */
  maxTagCount?: number | 'responsive';
}

export interface IamFieldSelectProps extends CommonProps {
  mode?: undefined;
  value?: string | null;
  onChange?: (value: string | undefined) => void;
}

export interface IamFieldMultiSelectProps extends CommonProps {
  mode: 'multiple';
  value?: string[] | null;
  onChange?: (value: string[]) => void;
}

export function IamFieldSelect(props: IamFieldSelectProps) {
  const { mode: _mode, value, onChange, ...rest } = props;
  return (
    <FieldSelect
      {...rest}
      value={value ?? undefined}
      onChange={(next) => onChange?.(typeof next === 'string' ? next : undefined)}
    />
  );
}

export function IamFieldMultiSelect(props: IamFieldMultiSelectProps) {
  const { mode, value, onChange, ...rest } = props;
  return (
    <FieldSelect
      {...rest}
      mode={mode}
      value={value ?? []}
      onChange={(next) => onChange?.(Array.isArray(next) ? next : [])}
      maxTagCount={rest.maxTagCount ?? 'responsive'}
    />
  );
}

type InternalProps = CommonProps & {
  mode?: 'multiple';
  value?: string | string[];
  onChange: (value: string | string[]) => void;
};

/** 分组下拉框里的一行：要么是分组标题，要么是一个可选字段。 */
type SelectRow = FieldSelectOption | FieldSelectGroup;

/** antd 只会拿叶子行去调 filterOption 与 optionRender，但类型上两种行都可能出现。 */
function isLeafRow(row: SelectRow | undefined): row is FieldSelectOption {
  return row !== undefined && 'value' in row;
}

function FieldSelect({ usage, mode, value, onChange, placeholder, maxTagCount, ...rest }: InternalProps) {
  const { grouped, loading, error, reload } = useIamFields(usage);
  const rows = useMemo(() => withLegacyValues(grouped, asList(value)), [grouped, value]);
  // 搜索要同时命中中文名与英文字段名，所以按 value 建一张反查表；
  // antd 自带的 optionFilterProp 只能看一个属性，管理员记得的却常常是 realName 这种拼法
  const byName = useMemo(() => {
    const map = new Map<string, FieldSelectOption>();
    rows.forEach((group) => group.options.forEach((option) => map.set(option.value, option)));
    return map;
  }, [rows]);

  return (
    <Select<string | string[], SelectRow>
      {...rest}
      mode={mode}
      showSearch
      loading={loading}
      value={value}
      maxTagCount={maxTagCount}
      onChange={onChange}
      options={rows}
      placeholder={placeholder ?? '请选择字段'}
      filterOption={(input, option) => matches(input, isLeafRow(option) ? option.value : undefined, byName)}
      notFoundContent={notFound(loading, error, reload)}
      optionRender={(option) => (isLeafRow(option.data) ? renderRow(option.data) : null)}
    />
  );
}

function renderRow(option: FieldSelectOption) {
  const field = option.option;
  return (
    <span title={describeIamField(field) || undefined}>
      <span>{field.label || field.name}</span>
      <span className="nx-mono nx-faint" style={{ marginLeft: 8, fontSize: 12 }}>
        {field.name}
      </span>
    </span>
  );
}

function matches(input: string, value: unknown, byName: Map<string, FieldSelectOption>): boolean {
  const keyword = input.trim().toLowerCase();
  if (keyword.length === 0) {
    return true;
  }
  if (typeof value !== 'string') {
    return false;
  }
  const field = byName.get(value)?.option;
  const haystack = field ? `${field.label} ${field.name} ${field.hint ?? ''}` : value;
  return haystack.toLowerCase().includes(keyword);
}

function notFound(loading: boolean, error: string | null, reload: () => void): ReactNode {
  if (loading) {
    return <span className="nx-muted">正在加载候选字段…</span>;
  }
  if (error) {
    return (
      <div style={{ padding: '4px 0' }}>
        <div className="nx-muted" style={{ marginBottom: 8 }}>
          候选字段加载失败：{error}
        </div>
        <Button size="small" onClick={reload}>
          重试
        </Button>
      </div>
    );
  }
  return <span className="nx-muted">该用途下没有可选字段</span>;
}

function asList(value: string | string[] | undefined | null): string[] {
  if (Array.isArray(value)) {
    return value.filter((item): item is string => typeof item === 'string' && item.length > 0);
  }
  return typeof value === 'string' && value.length > 0 ? [value] : [];
}

/** 不在当前候选里的已保存值补成一组「历史值」，让它照常显示而不是变成一个空白框。 */
function withLegacyValues(grouped: FieldSelectGroup[], values: string[]): FieldSelectGroup[] {
  const known = new Set<string>();
  grouped.forEach((group) => group.options.forEach((option) => known.add(option.value)));
  const legacy = values.filter((name) => !known.has(name));
  if (legacy.length === 0) {
    return grouped;
  }
  const hint = '不在当前候选清单中，后端可能已经不再认它';
  return [
    ...grouped,
    {
      label: '历史值',
      options: legacy.map((name) => ({
        label: name,
        value: name,
        title: hint,
        option: { name, label: name, group: '历史值', type: 'text', hint, custom: false },
      })),
    },
  ];
}
