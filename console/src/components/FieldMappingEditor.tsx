import { useEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { Button, Input, Select } from 'antd';
import { ArrowDownOutlined, ArrowUpOutlined, DeleteOutlined, PlusOutlined } from '@ant-design/icons';
import { IamFieldSelect } from '@/components/IamFieldSelect';

/**
 * 「一侧是外部系统的名字、一侧是 IAM 自己的字段」这类配置的行式编辑器。
 *
 * 两个导出对应后端的两种存储形态：
 *
 * - {@link FieldMappingEditor} 读写身份源的 {@code field_mapping}，规范形态是
 *   {@code {"rules":[{source,target,transform,args,default}]}}；
 * - {@link AttributeMapEditor} 读写扁平对象（SAML 的 {@code attribute_mapping}、CAS 的
 *   {@code attribute_release}、上游 IdP 的 {@code attribute_mapping}、代理路由的
 *   {@code header_mappings}），并靠 {@code iamSide} 说明 IAM 字段落在键还是值上 ——
 *   这四处方向并不一致：SAML 与上游 IdP 是 {@code {IAM字段: 外部名}}，
 *   CAS 与代理路由是 {@code {外部名: IAM字段}}。
 *
 * 两者都用结构化编辑器而不是 JSON 文本框：文本框里键名拼错不报错、只是不生效，
 * 而各处「不生效」的表现还不一样：同步器把拼错的目标当成扩展属性键，
 * 一直要到同步那个用户时才以「未定义的扩展字段」失败，报错点离配置动作隔着一整轮同步。
 */

const LINE = 'var(--nx-line-width, 1px) solid var(--nx-line)';
const HEAD_STYLE: CSSProperties = {
  display: 'grid',
  gap: 8,
  padding: '6px 0',
  borderBottom: LINE,
  color: 'var(--nx-muted)',
  fontSize: 12,
};
const ROW_STYLE: CSSProperties = {
  display: 'grid',
  gap: 8,
  padding: '8px 0',
  borderBottom: LINE,
  alignItems: 'start',
};
const ACTIONS_STYLE: CSSProperties = { display: 'flex', gap: 4, justifyContent: 'flex-end' };

// ---------------------------------------------------------------------------
// 身份源字段映射：{"rules":[…]}
// ---------------------------------------------------------------------------

/**
 * 后端 {@code FieldMapper} 支持的键名拼法，逐项对应。
 *
 * 历史上管理员写过四种形态（扁平 {@code {"mail":"email"}}、对象规则
 * {@code {"mail":{"target":"email"}}}、{@code {"rules":[…]}}、顶层数组），
 * 读取时四种都须接受，否则保存会丢弃无法识别的部分；写入时只输出规范形态。
 */
const RULE_LIST_KEYS = ['rules', 'mappings', 'fields', 'mapping'];
const SOURCE_KEYS = ['source', 'sourceAttribute', 'sourceField', 'from', 'src'];
const TARGET_KEYS = ['target', 'targetField', 'targetAttribute', 'to', 'iamField'];
const TRANSFORM_KEYS = ['transform', 'converter', 'type'];
const ARGS_KEYS = ['args', 'params'];
const DEFAULT_KEYS = ['default', 'defaultValue', 'fallback'];
const KNOWN_RULE_KEYS = new Set([
  ...SOURCE_KEYS,
  ...TARGET_KEYS,
  ...TRANSFORM_KEYS,
  ...ARGS_KEYS,
  ...DEFAULT_KEYS,
]);

/** 变换清单与 {@code FieldMapper.applyTransform} 的两个 switch 一一对应，多一个都不行。 */
const TRANSFORMS: { value: string; label: string; args: string[] }[] = [
  { value: 'UPPER', label: '转大写', args: [] },
  { value: 'LOWER', label: '转小写', args: [] },
  { value: 'TRIM', label: '去首尾空白', args: [] },
  { value: 'SPLIT', label: '按分隔符拆分', args: ['分隔符，默认逗号', '取下标（可选，从 0 开始）'] },
  { value: 'DATE_FORMAT', label: '日期格式转换', args: ['源日期格式，如 yyyyMMdd；输出恒为 yyyy-MM-dd'] },
  { value: 'CONSTANT', label: '常量', args: ['常量值；留空则改用「默认值」'] },
  { value: 'TEMPLATE', label: '模板拼接', args: ['模板，{字段名} 取扩展属性、{value} 取源值'] },
];

interface MappingRow {
  key: string;
  source: string;
  target: string;
  transform: string;
  args: string[];
  defaultValue: string;
  /** 原规则对象里表格表示不了的键，原样留着，保存时一并写回，不做无声丢弃。 */
  extra: Record<string, unknown>;
}

export interface FieldMappingEditorProps {
  /** JSON 文本，与 CrudPage 的 {@code type: 'json'} 字段存取口径一致。 */
  value?: string | null;
  onChange?: (value: string) => void;
  /** IAM 侧下拉框的用途，身份源用 {@code syncTarget}。 */
  usage: string;
  disabled?: boolean;
  sourceLabel?: string;
  targetLabel?: string;
}

const MAPPING_COLUMNS = '1fr 1.2fr 1.4fr 1fr 96px';

export function FieldMappingEditor({
  value,
  onChange,
  usage,
  disabled,
  sourceLabel = '源字段',
  targetLabel = 'IAM 字段',
}: FieldMappingEditorProps) {
  const [rows, setRows, parseError, skipped, extras] = useParsedRows(value, onChange, parseMapping, serializeMapping);

  if (parseError) {
    return <BrokenJson reason={parseError} value={value ?? ''} onChange={onChange} disabled={disabled} />;
  }

  const update = (key: string, patch: Partial<MappingRow>) =>
    setRows(rows.map((row) => (row.key === key ? { ...row, ...patch } : row)));

  return (
    <div>
      <div style={{ ...HEAD_STYLE, gridTemplateColumns: MAPPING_COLUMNS }}>
        <span>{sourceLabel}</span>
        <span>{targetLabel}</span>
        <span>变换</span>
        <span>默认值</span>
        <span />
      </div>
      {rows.map((row, index) => (
        <div key={row.key} style={{ ...ROW_STYLE, gridTemplateColumns: MAPPING_COLUMNS }}>
          <Input
            size="small"
            className="nx-mono"
            disabled={disabled}
            value={row.source}
            placeholder="mail"
            onChange={(event) => update(row.key, { source: event.target.value })}
          />
          <div>
            <IamFieldSelect
              size="small"
              usage={usage}
              disabled={disabled}
              value={row.target}
              placeholder="选择 IAM 字段"
              onChange={(next) => update(row.key, { target: next ?? '' })}
            />
            {row.target.trim() === '' ? (
              <div style={{ color: 'var(--nx-faint)', fontSize: 12, marginTop: 2 }}>
                没有 IAM 字段的映射行不会生效，保存后会被后端丢掉
              </div>
            ) : null}
          </div>
          <div>
            <Select
              size="small"
              style={{ width: '100%' }}
              allowClear
              disabled={disabled}
              value={row.transform || undefined}
              placeholder="不变换"
              options={transformOptions(row.transform)}
              onChange={(next) => update(row.key, { transform: next ?? '', args: [] })}
            />
            {transformOf(row.transform).args.map((placeholder, at) => (
              <Input
                key={placeholder}
                size="small"
                className="nx-mono"
                style={{ marginTop: 4 }}
                disabled={disabled}
                value={row.args[at] ?? ''}
                placeholder={placeholder}
                onChange={(event) =>
                  update(row.key, { args: withArg(row.args, at, event.target.value) })
                }
              />
            ))}
          </div>
          <Input
            size="small"
            disabled={disabled}
            value={row.defaultValue}
            placeholder="源值为空时用它"
            onChange={(event) => update(row.key, { defaultValue: event.target.value })}
          />
          <RowActions
            disabled={disabled}
            index={index}
            total={rows.length}
            onDelete={() => setRows(rows.filter((item) => item.key !== row.key))}
            onMove={(to) => setRows(move(rows, index, to))}
          />
        </div>
      ))}
      <EditorFooter
        disabled={disabled}
        onAdd={() => setRows([...rows, blankMappingRow(nextKey(rows))])}
        addLabel="添加映射"
      />
      {skipped.length > 0 ? (
        <ReadOnlyNote
          title="以下条目后端读不出来，保存时原样保留"
          items={skipped}
        />
      ) : null}
      {extras.length > 0 ? (
        <ReadOnlyNote
          title="以下写法表格里表示不了，保存时原样保留"
          items={extras}
        />
      ) : null}
    </div>
  );
}

function transformOf(transform: string) {
  return TRANSFORMS.find((item) => item.value === transform) ?? { value: transform, label: transform, args: [] };
}

/** 存量的未知变换要照常显示出来：后端对它只留一行 debug 日志然后按原值透传。 */
function transformOptions(transform: string) {
  const options = TRANSFORMS.map((item) => ({ value: item.value, label: item.label }));
  if (transform && !TRANSFORMS.some((item) => item.value === transform)) {
    options.push({ value: transform, label: `${transform}（后端不识别，按原值透传）` });
  }
  return options;
}

function withArg(args: string[], at: number, text: string): string[] {
  const next = [...args];
  next[at] = text;
  return next;
}

function blankMappingRow(key: string): MappingRow {
  return { key, source: '', target: '', transform: '', args: [], defaultValue: '', extra: {} };
}

function parseMapping(text: string, keyOf: () => string): Parsed<MappingRow> {
  const parsed = parseJson(text);
  if (parsed.error || parsed.value === undefined) {
    return { rows: [], error: parsed.error, skipped: [], extras: [] };
  }
  const rows: MappingRow[] = [];
  const skipped: string[] = [];

  const push = (draft: RowDraft | null, origin: string) => {
    if (draft) {
      rows.push({ ...blankMappingRow(keyOf()), ...draft });
    } else {
      skipped.push(origin);
    }
  };

  if (Array.isArray(parsed.value)) {
    parsed.value.forEach((item, at) => push(readRule(item, ''), `第 ${at + 1} 项`));
    return { rows, error: null, skipped, extras: collectExtras(rows) };
  }
  if (typeof parsed.value !== 'object' || parsed.value === null) {
    return { rows: [], error: '必须是 JSON 对象或数组', skipped: [], extras: [] };
  }

  const record = parsed.value as Record<string, unknown>;
  RULE_LIST_KEYS.forEach((listKey) => {
    const list = record[listKey];
    if (!Array.isArray(list)) {
      return;
    }
    list.forEach((item, at) => push(readRule(item, ''), `${listKey}[${at}]`));
  });
  // 与后端 FieldMapper.parseRules 一致：规则数组之外的顶层键也按扁平映射读。
  // 少认一种形态，保存时就会把它静默丢掉
  Object.entries(record).forEach(([source, definition]) => {
    if (RULE_LIST_KEYS.includes(source)) {
      return;
    }
    if (typeof definition === 'string') {
      rows.push({ ...blankMappingRow(keyOf()), source, target: definition });
      return;
    }
    if (typeof definition === 'object' && definition !== null && !Array.isArray(definition)) {
      const rule: Record<string, unknown> = { ...(definition as Record<string, unknown>) };
      // 后端对对象形态同时用外层键作为 source 与 target 的兜底
      if (!firstText(rule, SOURCE_KEYS)) {
        rule.source = source;
      }
      if (!firstText(rule, TARGET_KEYS)) {
        rule.target = source;
      }
      push(readRule(rule, ''), source);
      return;
    }
    skipped.push(`${source}: ${JSON.stringify(definition)}`);
  });
  return { rows, error: null, skipped, extras: collectExtras(rows) };
}

interface RowDraft {
  source: string;
  target: string;
  transform: string;
  args: string[];
  defaultValue: string;
  extra: Record<string, unknown>;
}

function readRule(value: unknown, fallbackSource: string): RowDraft | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return null;
  }
  const record = value as Record<string, unknown>;
  const extra: Record<string, unknown> = {};
  Object.entries(record).forEach(([key, item]) => {
    if (!KNOWN_RULE_KEYS.has(key)) {
      extra[key] = item;
    }
  });
  const argsKey = ARGS_KEYS.find((key) => record[key] !== undefined) ?? ARGS_KEYS[0];
  return {
    source: firstText(record, SOURCE_KEYS) || fallbackSource,
    target: firstText(record, TARGET_KEYS),
    transform: firstText(record, TRANSFORM_KEYS).toUpperCase(),
    args: positionalArgs(record[argsKey]),
    defaultValue: firstText(record, DEFAULT_KEYS),
    extra,
  };
}

function positionalArgs(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.map((item) => (item === null || item === undefined ? '' : String(item)));
  }
  if (typeof value === 'string') {
    return [value];
  }
  return [];
}

function collectExtras(rows: MappingRow[]): string[] {
  const notes: string[] = [];
  rows.forEach((row) => {
    Object.entries(row.extra).forEach(([key, item]) => {
      notes.push(`${row.source || '(无源字段)'} → ${row.target || '(无目标)'} 的 ${key}: ${JSON.stringify(item)}`);
    });
  });
  return notes;
}

function serializeMapping(rows: MappingRow[]): string {
  const rules = rows
    .map((row) => {
      const rule: Record<string, unknown> = {};
      if (row.source.trim()) {
        rule.source = row.source.trim();
      }
      if (row.target.trim()) {
        rule.target = row.target.trim();
      }
      if (row.transform.trim()) {
        rule.transform = row.transform.trim();
      }
      const args = row.args.map((item) => item.trim());
      // 尾部空参数不写：SPLIT 只填了分隔符时不该多出一个 ""
      while (args.length > 0 && args[args.length - 1] === '') {
        args.pop();
      }
      if (args.length > 0) {
        rule.args = args;
      }
      if (row.defaultValue.trim()) {
        rule.default = row.defaultValue.trim();
      }
      Object.entries(row.extra).forEach(([key, item]) => {
        if (!(key in rule)) {
          rule[key] = item;
        }
      });
      return rule;
    })
    .filter((rule) => Object.keys(rule).length > 0);
  return rules.length === 0 ? '' : JSON.stringify({ rules }, null, 2);
}

// ---------------------------------------------------------------------------
// 扁平对象映射：SAML / CAS / 上游 IdP / 代理路由
// ---------------------------------------------------------------------------

interface AttributeRow {
  key: string;
  name: string;
  value: string;
  /** 原值不是字符串，保存后会变成字符串，得让管理员看见这件事 */
  coerced: boolean;
}

export interface AttributeMapEditorProps {
  value?: string | null;
  onChange?: (value: string) => void;
  /** IAM 侧下拉框的用途，如 samlAttribute / casAttribute / upstreamTarget / proxyHeader。 */
  usage: string;
  /** IAM 字段落在对象的键上还是值上。四处消费方方向不一致，必须由调用方说清。 */
  iamSide: 'key' | 'value';
  keyLabel: string;
  valueLabel: string;
  keyPlaceholder?: string;
  valuePlaceholder?: string;
  disabled?: boolean;
  /**
   * 存量的顶层 JSON 是字符串数组时也当成行来编辑（每项同名释放）。
   *
   * 只有 CAS 的属性释放白名单认这种写法（CasServiceRegistry.attributeWhitelist
   * 把 ["username"] 读成 username -> username）。另外三处一律是对象，数组在那里是真错误，
   * 所以这条必须由调用方显式打开：普遍接受的话，上游 IdP 映射里一份写坏的数组
   * 会被静默转成一个能存进去、含义却完全不同的对象。
   */
  acceptsNameList?: boolean;
  /** 名称有格式要求时补一句，例如 CAS 属性名的字符集限制。 */
  hint?: ReactNode;
}

const ATTRIBUTE_COLUMNS = '1fr 1fr 96px';

export function AttributeMapEditor({
  value,
  onChange,
  usage,
  iamSide,
  keyLabel,
  valueLabel,
  keyPlaceholder,
  valuePlaceholder,
  disabled,
  acceptsNameList = false,
  hint,
}: AttributeMapEditorProps) {
  const [rows, setRows, parseError, skipped] = useParsedRows(
    value,
    onChange,
    (text, keyOf) => parseAttributes(text, keyOf, acceptsNameList),
    serializeAttributes,
  );

  if (parseError) {
    return <BrokenJson reason={parseError} value={value ?? ''} onChange={onChange} disabled={disabled} />;
  }

  const update = (key: string, patch: Partial<AttributeRow>) =>
    setRows(rows.map((row) => (row.key === key ? { ...row, ...patch } : row)));
  const duplicates = duplicatedNames(rows);

  const iamCell = (row: AttributeRow, side: 'key' | 'value') => (
    <IamFieldSelect
      size="small"
      usage={usage}
      disabled={disabled}
      value={side === 'key' ? row.name : row.value}
      placeholder="选择 IAM 字段"
      onChange={(next) => update(row.key, side === 'key' ? { name: next ?? '' } : { value: next ?? '' })}
    />
  );
  const textCell = (row: AttributeRow, side: 'key' | 'value') => (
    <Input
      size="small"
      className="nx-mono"
      disabled={disabled}
      value={side === 'key' ? row.name : row.value}
      placeholder={side === 'key' ? keyPlaceholder : valuePlaceholder}
      onChange={(event) => update(row.key, side === 'key' ? { name: event.target.value } : { value: event.target.value })}
    />
  );

  return (
    <div>
      <div style={{ ...HEAD_STYLE, gridTemplateColumns: ATTRIBUTE_COLUMNS }}>
        <span>{keyLabel}</span>
        <span>{valueLabel}</span>
        <span />
      </div>
      {rows.map((row, index) => (
        <div key={row.key} style={{ ...ROW_STYLE, gridTemplateColumns: ATTRIBUTE_COLUMNS }}>
          {iamSide === 'key' ? iamCell(row, 'key') : textCell(row, 'key')}
          <div>
            {iamSide === 'value' ? iamCell(row, 'value') : textCell(row, 'value')}
            {row.coerced ? (
              <div style={{ color: 'var(--nx-faint)', fontSize: 12, marginTop: 2 }}>原值不是字符串，保存后会变成字符串</div>
            ) : null}
          </div>
          <RowActions
            disabled={disabled}
            index={index}
            total={rows.length}
            onDelete={() => setRows(rows.filter((item) => item.key !== row.key))}
            onMove={(to) => setRows(move(rows, index, to))}
          />
        </div>
      ))}
      <EditorFooter
        disabled={disabled}
        onAdd={() =>
          setRows([...rows, { key: nextKey(rows), name: '', value: '', coerced: false }])
        }
        addLabel="添加一行"
      />
      {duplicates.length > 0 ? (
        <div style={{ color: 'var(--nx-faint)', fontSize: 12, marginTop: 8 }}>
          重复的键只会保留最后一行：{duplicates.join('、')}
        </div>
      ) : null}
      {skipped.length > 0 ? (
        <ReadOnlyNote title="以下条目不是字符串映射，保存时原样保留" items={skipped} />
      ) : null}
      {hint ? <div style={{ color: 'var(--nx-muted)', fontSize: 12, marginTop: 8 }}>{hint}</div> : null}
    </div>
  );
}

function duplicatedNames(rows: AttributeRow[]): string[] {
  const seen = new Map<string, number>();
  rows.forEach((row) => {
    const name = row.name.trim();
    if (name) {
      seen.set(name, (seen.get(name) ?? 0) + 1);
    }
  });
  return [...seen.entries()].filter(([, count]) => count > 1).map(([name]) => name);
}

function parseAttributes(
  text: string,
  keyOf: () => string,
  acceptsNameList: boolean,
): Parsed<AttributeRow> {
  const parsed = parseJson(text);
  if (parsed.error || parsed.value === undefined) {
    return { rows: [], error: parsed.error, skipped: [], extras: [] };
  }
  if (Array.isArray(parsed.value)) {
    // 数组写法只在 acceptsNameList 打开时是合法的（CAS 的同名释放），
    // 存回去时一律写成对象形态：attributeWhitelist 两种都读，而对象能表达改名，数组不能
    return acceptsNameList
      ? nameListRows(parsed.value, keyOf)
      : { rows: [], error: '必须是 JSON 对象，形如 {"a":"b"}', skipped: [], extras: [] };
  }
  if (typeof parsed.value !== 'object' || parsed.value === null) {
    return { rows: [], error: '必须是 JSON 对象，形如 {"a":"b"}', skipped: [], extras: [] };
  }
  const rows: AttributeRow[] = [];
  const skipped: string[] = [];
  Object.entries(parsed.value as Record<string, unknown>).forEach(([name, item]) => {
    if (item === null || item === undefined) {
      skipped.push(`${name}: ${JSON.stringify(item)}`);
      return;
    }
    const isText = typeof item === 'string';
    rows.push({
      key: keyOf(),
      name,
      value: isText ? (item as string) : JSON.stringify(item),
      coerced: !isText,
    });
  });
  return { rows, error: null, skipped, extras: [] };
}

/** ["username","email"] 这种写法：名字既是下发给客户端的属性名，也是取值来源。 */
function nameListRows(value: unknown[], keyOf: () => string): Parsed<AttributeRow> {
  const rows: AttributeRow[] = [];
  const skipped: string[] = [];
  value.forEach((item) => {
    if (typeof item === 'string' && item.trim() !== '') {
      const name = item.trim();
      rows.push({ key: keyOf(), name, value: name, coerced: false });
      return;
    }
    // 不静默丢：数组中混入对象或数字，说明该配置本就不是「同名释放」，
    // 少列一项会让管理员以为它生效着
    skipped.push(JSON.stringify(item));
  });
  return { rows, error: null, skipped, extras: [] };
}

function serializeAttributes(rows: AttributeRow[]): string {
  const result: Record<string, string> = {};
  rows.forEach((row) => {
    const name = row.name.trim();
    if (name) {
      result[name] = row.value.trim();
    }
  });
  return Object.keys(result).length === 0 ? '' : JSON.stringify(result, null, 2);
}

// ---------------------------------------------------------------------------
// 两个编辑器共用的骨架
// ---------------------------------------------------------------------------

interface Parsed<T> {
  rows: T[];
  error: string | null;
  skipped: string[];
  extras: string[];
}

/**
 * 受控 JSON 文本 ↔ 行数组 的同步。
 *
 * 行必须放在 state 里（而不是每次渲染都从 value 解析），因为 React 需要稳定的 rowKey：
 * 边打字边重新解析会让 key 随内容变化，输入框每敲一个字就重挂载一次、光标跳到末尾。
 * 因此这里记住「上一次自己吐出去的字符串」，只有外部真的换了值（打开另一条记录）才重解析。
 */
function useParsedRows<T>(
  value: string | null | undefined,
  onChange: ((value: string) => void) | undefined,
  parse: (text: string, keyOf: () => string) => Parsed<T>,
  serialize: (rows: T[]) => string,
): [T[], (rows: T[]) => void, string | null, string[], string[]] {
  const seq = useRef(0);
  const keyOf = () => `r${(seq.current += 1)}`;
  const initial = useMemo(() => parse(value ?? '', keyOf), []);
  const [rows, setRowsState] = useState<T[]>(initial.rows);
  const [error, setError] = useState<string | null>(initial.error);
  const [skipped, setSkipped] = useState<string[]>(initial.skipped);
  const [extras, setExtras] = useState<string[]>(initial.extras);
  // 记的是「父级当前持有的那串文本」，不是本组件序列化出来的规范形态。
  // 存量配置常常是扁平形态，两者不相等；拿序列化结果当起点会让挂载时的 effect
  // 误判成外部换了值、重解析一遍并换掉所有 rowKey，输入框还没打字就先重挂载一次
  const emitted = useRef(value ?? '');

  useEffect(() => {
    const incoming = value ?? '';
    if (incoming === emitted.current) {
      return;
    }
    emitted.current = incoming;
    const parsed = parse(incoming, keyOf);
    setRowsState(parsed.rows);
    setError(parsed.error);
    setSkipped(parsed.skipped);
    setExtras(parsed.extras);
    // 只依赖 value：需要重解析的时机就是「外面换了一份文本」（打开了另一条记录，
    // 或者 CrudPage 在挂载后才 setFieldsValue），而不是调用方重新构造了一次 parse。
    // AttributeMapEditor 传进来的 parse 是闭包，每次渲染都是新对象，
    // 放进依赖会让这个 effect 每次渲染都跑一遍；keyOf 只依赖 ref，同样不必进依赖
  }, [value]);

  const setRows = (next: T[]) => {
    setRowsState(next);
    const text = serialize(next);
    emitted.current = text;
    onChange?.(text);
  };
  return [rows, setRows, error, skipped, extras];
}

function parseJson(text: string): { value?: unknown; error: string | null } {
  const raw = text.trim();
  if (raw === '') {
    return { error: null };
  }
  try {
    const value = JSON.parse(raw);
    // MySQL 的 JSON 列在「没配过」时存的就是字面量 null，它等价于空映射，
    // 不是一种需要人工去删的错误写法
    return value === null ? { error: null } : { value, error: null };
  } catch {
    return { error: '不是合法的 JSON，无法用表格编辑' };
  }
}

function firstText(record: Record<string, unknown>, keys: string[]): string {
  for (const key of keys) {
    const item = record[key];
    if (item !== null && item !== undefined && String(item).trim() !== '') {
      return String(item).trim();
    }
  }
  return '';
}

function nextKey(rows: { key: string }[]): string {
  return `r${rows.length + 1}-${Date.now().toString(36)}`;
}

function move<T>(rows: T[], from: number, to: number): T[] {
  if (to < 0 || to >= rows.length || to === from) {
    return rows;
  }
  const next = [...rows];
  const [item] = next.splice(from, 1);
  next.splice(to, 0, item);
  return next;
}

function RowActions({
  index,
  total,
  disabled,
  onMove,
  onDelete,
}: {
  index: number;
  total: number;
  disabled?: boolean;
  onMove: (to: number) => void;
  onDelete: () => void;
}) {
  return (
    <div style={ACTIONS_STYLE}>
      {/* 纯图标按钮必须自带名字：仅凭图标无法区分上移 / 下移 / 删除，读屏软件也会将其读作空按钮 */}
      <Button
        size="small"
        type="text"
        aria-label="上移行"
        title="上移行"
        icon={<ArrowUpOutlined />}
        disabled={disabled || index === 0}
        onClick={() => onMove(index - 1)}
      />
      <Button
        size="small"
        type="text"
        aria-label="下移行"
        title="下移行"
        icon={<ArrowDownOutlined />}
        disabled={disabled || index === total - 1}
        onClick={() => onMove(index + 1)}
      />
      <Button
        size="small"
        type="text"
        danger
        aria-label="删除行"
        title="删除行"
        icon={<DeleteOutlined />}
        disabled={disabled}
        onClick={onDelete}
      />
    </div>
  );
}

function EditorFooter({
  disabled,
  onAdd,
  addLabel,
}: {
  disabled?: boolean;
  onAdd: () => void;
  addLabel: string;
}) {
  return (
    <Button
      size="small"
      type="dashed"
      icon={<PlusOutlined />}
      style={{ marginTop: 8 }}
      disabled={disabled}
      onClick={onAdd}
    >
      {addLabel}
    </Button>
  );
}

function ReadOnlyNote({ title, items }: { title: string; items: string[] }) {
  return (
    <div style={{ marginTop: 8, color: 'var(--nx-muted)', fontSize: 12 }}>
      <div>{title}（表格中不可编辑，且不会丢失）：</div>
      <ul style={{ margin: '4px 0 0', paddingLeft: 18 }} className="nx-mono">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </div>
  );
}

/**
 * 存量 JSON 损坏时的兜底：不表现为可编辑，直接显示原文供管理员手工修改。
 *
 * 静默地把损坏 JSON 当成空映射是风险最高的处理：保存后整份配置丢失，
 * 且界面上无法看出原有内容。
 */
function BrokenJson({
  reason,
  value,
  onChange,
  disabled,
}: {
  reason: string;
  value: string;
  onChange?: (value: string) => void;
  disabled?: boolean;
}) {
  return (
    <div>
      <div style={{ color: 'var(--nx-muted)', fontSize: 12, marginBottom: 6 }}>
        已保存的内容{reason}，请先修正原文，修正后会自动切换回表格编辑。
      </div>
      <Input.TextArea
        rows={6}
        className="nx-mono"
        disabled={disabled}
        value={value}
        onChange={(event) => onChange?.(event.target.value)}
      />
    </div>
  );
}
