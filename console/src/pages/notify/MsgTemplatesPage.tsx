import { useEffect, useMemo, useRef, useState, type MutableRefObject, type ReactNode } from 'react';
import { Button, Drawer, Form, Input, Select, Space, type FormInstance, type TableColumnsType } from 'antd';
import { del, emptyPage, get, post, type PageResult } from '@/api/client';
import {
  describeIamField,
  IamFieldUsage,
  useIamFields,
  type FieldSelectGroup,
  type FieldSelectOption,
  type IamFieldOption,
} from '@/api/meta';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { DataTable } from '@/components/DataTable';
import { WebhookSelect } from '@/components/EntitySelects';
import { ConfirmAction, Hint, JsonBlock, KeyValue, StatusTag, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import {
  CHANNEL_TEXT,
  labelOf,
  renderSendOutcome,
  RunModal,
  SCENE_TEXT,
  UpsertModal,
  type FormField,
} from '@/pages/notify/channelConfig';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

interface TemplateRow {
  id: number;
  tenantId?: number;
  code?: string;
  name?: string;
  channel?: string;
  scene?: string;
  subjectTemplate?: string;
  contentTemplate?: string;
  blocksJson?: string;
  contentType?: string;
  editorMode?: string;
  variables?: string;
  defaultLocale?: string;
  smsSignName?: string;
  smsTplId?: string;
  currentVersion?: number;
  systemBuiltin?: number;
  status?: string;
  updatedAt?: string;
}

interface I18nRow {
  id: number;
  locale?: string;
  subjectTemplate?: string;
  contentTemplate?: string;
  blocksJson?: string;
  currentVersion?: number;
  status?: string;
  updatedAt?: string;
}

interface VersionRow {
  id: number;
  locale?: string;
  version?: number;
  subjectTemplate?: string;
  contentTemplate?: string;
  changeNote?: string;
  createdAt?: string;
  createdBy?: string;
}

/** RunModal 的一次调用意图：预览与测试发送共用同一个弹窗组件，靠它区分 */
interface RunTarget {
  key: string;
  title: string;
  description: string;
  api: string;
  okText: string;
  fields: FormField[];
  confirm?: { title: ReactNode; description?: ReactNode };
  renderResult: (result: unknown) => ReactNode;
}

const CONTENT_TYPE_OPTIONS = [
  { label: 'HTML', value: 'HTML' },
  { label: '纯文本', value: 'TEXT' },
];

const EDITOR_MODE_OPTIONS = [
  { label: '源码', value: 'SOURCE' },
  { label: '可视化（分块 JSON）', value: 'VISUAL' },
];

/** 品牌与运行时自动注入的变量，渲染时由后端填充，不需要管理员手填 */
const AUTO_INJECTED = new Set([
  'platformName',
  'companyName',
  'logoUrl',
  'primaryColor',
  'copyright',
  'currentYear',
  'baseUrl',
  'unsubscribeUrl',
]);

/** 后端 TemplateService.CONSOLE_LINK_KEYS 逐项对应：这些名字的相对路径值会在渲染前补成控制台绝对地址 */
const CONSOLE_LINK_KEYS = new Set(['consoleUrl', 'actionUrl', 'linkUrl', 'link', 'reviewUrl']);

/**
 * 占位符插入器在表单里的字段名。
 *
 * UpsertModal 的 payloadOf 会把每个声明过的字段都写进请求体，所以这个纯界面辅助字段
 * 必须在 transform 里删掉——后端的 SaveRequest / I18nSaveRequest 上都没有它。
 */
const PLACEHOLDER_FIELD = '__placeholderPicker';

interface DeclaredVariable {
  name: string;
  description: string;
}

/**
 * 解析模板的变量声明（variables 字段，[{name, description}] 形状的 JSON）。
 *
 * 非法 JSON 一律返回空清单而不是报错：这个字段本身就是一个正在编辑的文本框，
 * 管理员敲到半个中括号时「模板声明的变量」组暂时消失、敲完整了自己回来，
 * 比往脸上弹一个解析错误符合直觉。
 */
function parseDeclaredVariables(raw?: string | null): DeclaredVariable[] {
  if (raw == null || raw.trim() === '') {
    return [];
  }
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    const result: DeclaredVariable[] = [];
    for (const item of parsed) {
      if (item && typeof item === 'object') {
        const entry = item as Record<string, unknown>;
        if (typeof entry.name === 'string' && entry.name !== '') {
          result.push({
            name: entry.name,
            description: typeof entry.description === 'string' ? entry.description : '',
          });
        }
      }
    }
    return result;
  } catch {
    return [];
  }
}

/** 最近一次获得焦点的内容文本框：占位符插入器靠它决定写进哪个字段、写在光标的哪一侧 */
interface EditorTracker {
  name: string | null;
  element: HTMLTextAreaElement | null;
}

type EditorTrackerRef = MutableRefObject<EditorTracker>;

/** 分组下拉框里的一行：要么是分组标题，要么是一个可插入的占位符 */
type PlaceholderRow = FieldSelectOption | FieldSelectGroup;

/** antd 只会拿叶子行去调 filterOption 与 optionRender，但类型上两种行都可能出现 */
function isOptionRow(row: PlaceholderRow | undefined): row is FieldSelectOption {
  return row !== undefined && 'value' in row;
}

/**
 * 候选行 = 后端 TemplateVariableProvider 下发的自动注入变量（已按品牌/运行环境分组）
 * + 本模板 variables 字段自己声明的变量。
 *
 * 两个来源的语义不同：前者每个模板渲染时必然被注入，后者要业务调用方传了才有值，
 * 所以声明组单独成段、hint 里写明「调用方没传时占位符原样留在正文里」——
 * PlaceholderResolver 对未知变量不做清空而是原样保留，收件人会直接看到那对花括号。
 */
function mergedRows(grouped: FieldSelectGroup[], declared: DeclaredVariable[]): PlaceholderRow[] {
  const injected = new Set<string>();
  grouped.forEach((group) => group.options.forEach((option) => injected.add(option.value)));
  // 与自动注入变量重名的声明不给第二行：名字相同渲染结果也相同，出现两行只会让人猜该点哪个
  const extra = declared.filter((item) => !injected.has(item.name));
  if (extra.length === 0) {
    return grouped;
  }
  return [
    ...grouped,
    {
      label: '本模板声明的变量',
      options: extra.map((item) => {
        const hint = declaredHint(item);
        const option: IamFieldOption = {
          name: item.name,
          label: item.description === '' ? item.name : item.description,
          group: '本模板声明的变量',
          type: 'text',
          hint,
          custom: true,
        };
        return { label: option.label, value: option.name, title: hint, option };
      }),
    },
  ];
}

function declaredHint(item: DeclaredVariable): string {
  const base =
    item.description === ''
      ? '模板 variables 字段声明，业务调用方渲染时传入才有值；没传时占位符原样留在正文里'
      : `${item.description}。模板 variables 字段声明，业务调用方渲染时传入才有值；没传时占位符原样留在正文里`;
  return CONSOLE_LINK_KEYS.has(item.name)
    ? `${base}。以 / 开头的相对路径会在渲染前改写成控制台绝对地址（站内信渠道保持原样）`
    : base;
}

function renderPickerRow(row: FieldSelectOption) {
  const field = row.option;
  return (
    <span title={describeIamField(field) || undefined}>
      <span>{field.label || field.name}</span>
      <span className="nx-mono nx-faint" style={{ marginLeft: 8, fontSize: 12 }}>
        {field.name}
      </span>
    </span>
  );
}

/** 搜索同时命中中文名与变量名，与 IamFieldSelect 的口径一致 */
function rowMatches(input: string, row: PlaceholderRow | undefined): boolean {
  const keyword = input.trim().toLowerCase();
  if (keyword.length === 0) {
    return true;
  }
  if (!isOptionRow(row)) {
    return false;
  }
  const field = row.option;
  return `${field.label} ${field.name} ${field.hint ?? ''}`.toLowerCase().includes(keyword);
}

/**
 * 下拉框为空时的说明。重试按钮不放在这里：error 非空时下方常驻的错误行已经带了原因和重试，
 * 再在 notFoundContent 里塞一个只会让同一件事出现两个按钮。
 */
function pickerNotFound(loading: boolean, error: string | null): ReactNode {
  if (loading) {
    return <span className="nx-muted">正在加载占位符候选…</span>;
  }
  if (error) {
    return <span className="nx-muted">自动注入变量加载失败：{error}</span>;
  }
  return <span className="nx-muted">没有可用占位符</span>;
}

/**
 * 把 {{name}} 写进目标文本框的光标处。
 *
 * 光标基准取 DOM textarea 自己的 value 与 selectionStart，而不是表单 store：受控组件下两者
 * 恒同步，而 selectionStart 只对 DOM 元素有意义。点下拉框会让文本框失焦，但浏览器会保留
 * 失焦元素的选区位置，所以「最近聚焦的文本框 + 它失焦前的光标」就是管理员心里的插入点。
 */
function insertPlaceholder(form: FormInstance, editors: EditorTrackerRef, fallbackField: string, snippet: string) {
  const focused = editors.current;
  const target = focused.name ?? fallbackField;
  const element = focused.name === target && focused.element !== null && focused.element.isConnected
    ? focused.element
    : null;
  if (element === null) {
    // 本弹窗中尚无任何文本框聚焦过：不存在光标位置，追加到正文末尾。
    // 该兜底行为写在插入器下方的提示中，不做隐式处理
    const current = form.getFieldValue(target);
    form.setFieldsValue({ [target]: `${typeof current === 'string' ? current : ''}${snippet}` });
    return;
  }
  const text = element.value;
  const start = element.selectionStart ?? text.length;
  const end = element.selectionEnd ?? text.length;
  form.setFieldsValue({ [target]: text.slice(0, start) + snippet + text.slice(end) });
  const caret = start + snippet.length;
  // setFieldsValue 的重渲染在本次离散事件内同步刷新，rAF 执行时 DOM 已是新值；
  // 再把焦点还回去、光标落在刚插入的文本之后，管理员可以接着打字或连续插入下一个
  requestAnimationFrame(() => {
    element.focus();
    element.setSelectionRange(caret, caret);
  });
}

interface PlaceholderInserterProps {
  editors: EditorTrackerRef;
  /** 没有任何文本框聚焦过时写入的字段，两个表单都是正文 */
  fallbackField: string;
  /** 模板行上的 variables 原始 JSON；多语言表单没有「变量声明」字段，声明从模板本体带过来 */
  declaredFallback?: string;
}

/**
 * 占位符插入器：以纯界面辅助字段的身份挂在模板表单里（component 直通 + transform 剔除）。
 *
 * 变量词表来自 GET /api/v1/meta/iam-fields?usage=templateVar，也就是后端
 * TemplateVariableProvider 与渲染时真正注入的是同一份清单——手敲变量名的年代，
 * 拼错一个字母的产物是收件人邮件正文里一对原样保留的花括号，控制台没有任何地方提示原因。
 */
function PlaceholderInserter({ editors, fallbackField, declaredFallback }: PlaceholderInserterProps) {
  const form = Form.useFormInstance();
  // 主表单自带「变量声明」字段：盯着它，管理员刚声明的变量立刻出现在候选里，不用保存后重开
  const liveDeclared = Form.useWatch('variables', form);
  const declaredSource =
    typeof liveDeclared === 'string' && liveDeclared.trim() !== '' ? liveDeclared : declaredFallback;
  const { grouped, loading, error, reload } = useIamFields(IamFieldUsage.templateVar);
  const rows = useMemo(
    () => mergedRows(grouped, parseDeclaredVariables(declaredSource)),
    [grouped, declaredSource],
  );
  const [picked, setPicked] = useState<string | undefined>(undefined);

  useEffect(() => {
    // 弹窗内容随关闭整体销毁（destroyOnHidden），上一次会话聚焦过的 textarea 已脱离文档；
    // 每次打开都从「未聚焦」重新开始，而不是把占位符追加进一个看不见的旧引用对应的字段
    editors.current = { name: null, element: null };
  }, [editors]);

  return (
    <div>
      <Select<string, PlaceholderRow>
        showSearch
        style={{ width: '100%' }}
        placeholder="选择占位符，插入到光标处"
        loading={loading}
        value={picked}
        options={rows}
        onChange={(name) => {
          // 插入器是「动作」不是「取值」：选完立即清空自身，回到待选状态供连续插入
          setPicked(undefined);
          insertPlaceholder(form, editors, fallbackField, `{{${name}}}`);
        }}
        filterOption={rowMatches}
        notFoundContent={pickerNotFound(loading, error)}
        optionRender={(option) => (isOptionRow(option.data) ? renderPickerRow(option.data) : null)}
      />
      {error ? (
        // 词表拉取失败时候选里只剩模板声明的变量，下拉框不是空的，notFoundContent 不会出现；
        // 失败原因必须就地摆出来，否则「少了八个自动注入变量」根本无从察觉
        <div style={{ marginTop: 4 }}>
          <Hint>自动注入变量加载失败：{error}</Hint>
          <Button type="link" size="small" onClick={reload}>
            重试
          </Button>
        </div>
      ) : null}
      <Hint style={{ display: 'block', marginTop: 4 }}>
        点选后以 {'{{变量名}}'} 写入最近聚焦的文本框（标题 / 正文 / 分块）的光标处；一个都没聚焦过时追加到正文末尾。
      </Hint>
    </div>
  );
}

/** 为内容文本框登记焦点：最后被聚焦的文本框即插入器的写入目标 */
function trackFocus(editors: EditorTrackerRef, name: string, element: HTMLTextAreaElement) {
  editors.current = { name, element };
}

function prettyJson(raw?: string | null): string | null {
  if (raw == null || raw.trim() === '') {
    return null;
  }
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    // 存量数据不是合法 JSON 时原样展示，让管理员自己修
    return raw;
  }
}

/**
 * 扫描模板里真实用到的占位符，生成预览/测试发送的变量输入框。
 *
 * 后端 PlaceholderResolver 同时支持 {{name}} 与 ${name} 两种写法，两处都要扫；
 * 模板 variables 字段声明的变量带中文说明，优先用它的顺序与标签。
 */
function variableFields(record: TemplateRow): FormField[] {
  const declared = new Map(
    parseDeclaredVariables(record.variables).map((item): [string, string] => [item.name, item.description]),
  );

  const pattern = /\{\{\s*([A-Za-z0-9_.-]+)\s*}}|\$\{\s*([A-Za-z0-9_.-]+)\s*}/g;
  const source = [record.subjectTemplate, record.contentTemplate, record.blocksJson]
    .filter((part): part is string => typeof part === 'string' && part !== '')
    .join('\n');
  const names = new Set<string>(declared.keys());
  let match: RegExpExecArray | null = pattern.exec(source);
  while (match !== null) {
    const name = match[1] ?? match[2];
    if (name) {
      names.add(name);
    }
    match = pattern.exec(source);
  }

  return [...names]
    .filter((name) => !AUTO_INJECTED.has(name))
    .map((name) => {
      const note = declared.get(name);
      return {
        name,
        label: note ? `${name}（${note}）` : name,
        span: 12 as const,
        tooltip: declared.has(name) ? '模板 variables 字段声明的变量' : '从模板正文占位符中扫描得到',
      };
    });
}

function localeField(record: TemplateRow): FormField {
  return {
    name: 'locale',
    label: '语言',
    span: 24,
    placeholder: `留空使用模板默认语言${record.defaultLocale ? `（当前 ${record.defaultLocale}）` : ''}`,
    tooltip: '填写已存在多语言版本的语言标记（如 en-US）时渲染该版本',
  };
}

function recipientField(record: TemplateRow): FormField {
  switch (String(record.channel ?? '').toUpperCase()) {
    case 'EMAIL':
      return { name: 'to', label: '收件邮箱', required: true, span: 24, placeholder: 'someone@example.com' };
    case 'SMS':
      return { name: 'to', label: '收件手机号', required: true, span: 24, placeholder: '13800000000' };
    case 'INBOX':
      return {
        name: 'to',
        label: '收件登录名',
        required: true,
        span: 24,
        tooltip: '站内信按登录名投递，会出现在该用户的站内消息里',
      };
    case 'WEBHOOK':
      return {
        name: 'to',
        label: 'Webhook 订阅',
        required: true,
        span: 24,
        tooltip:
          '这个渠道没有"收件人"：选「通知与集成 → Webhook」里的一条订阅，测试事件会真实投递到它登记的回调地址。'
          + '投递是同步的，对端返回的 HTTP 状态会原样显示出来',
        component: <WebhookRecipientField />,
      };
    default:
      return { name: 'to', label: '收件人', required: true, span: 24 };
  }
}

/**
 * Webhook 订阅选择器与字符串 {@code to} 之间的搬运层。
 *
 * <p>后端 {@code MsgTemplateController.webhookIdOf} 把 {@code to} 按 Long 解析，解析不出来就指名报错；
 * 而 {@link WebhookSelect} 认的是数字主键。这层只做两个方向的转换，不额外校验：
 * 存进表单的一直是没有前导零的数字串，与改造前手填的形态一致。</p>
 */
function WebhookRecipientField({
  value,
  onChange,
}: {
  value?: string;
  onChange?: (next?: string) => void;
}) {
  const parsed = value == null || value.trim() === '' ? Number.NaN : Number(value.trim());
  return (
    <WebhookSelect
      value={Number.isFinite(parsed) ? parsed : undefined}
      onChange={(next) => onChange?.(next == null ? undefined : String(next))}
      placeholder="选择 Webhook 订阅"
    />
  );
}

/** 预览与测试发送的请求体都是 { locale, to?, variables: {...} }，变量在表单里是平铺的 */
function wrapVariables(body: Record<string, unknown>): Record<string, unknown> {
  const { locale, to, ...variables } = body;
  const payload: Record<string, unknown> = { locale, variables };
  // to 必须留在顶层：后端 TestSendRequest 的 @NotBlank 读的是 body.to，把它折进 variables
  // 就等于没填，任何渠道的测试发送都会被打回「测试收件人不能为空」，而管理员明明填了。
  // 预览没有收件人字段，所以只在真的有值时才带上。
  if (to !== undefined && to !== null) {
    payload.to = to;
  }
  return payload;
}

function renderPreview(value: unknown): ReactNode {
  const rendered = (value ?? {}) as Record<string, unknown>;
  const content = typeof rendered.content === 'string' ? rendered.content : '';
  const sms = [rendered.smsSignName, rendered.smsTplId].filter((part) => part != null && part !== '').join(' / ');
  return (
    <>
      <KeyValue
        columns={2}
        items={[
          { label: '模板编码', value: rendered.code == null ? null : String(rendered.code) },
          { label: '渠道', value: rendered.channel == null ? null : String(rendered.channel) },
          { label: '语言', value: rendered.locale == null ? null : String(rendered.locale) },
          { label: '内容类型', value: rendered.contentType == null ? null : String(rendered.contentType) },
          { label: '渲染后标题', value: rendered.subject == null ? null : String(rendered.subject) },
          { label: '短信签名 / 模板 ID', value: sms },
        ]}
      />
      <div style={{ marginTop: 12 }}>
        <Hint>渲染后正文（源码，未做 HTML 渲染以免注入控制台页面）</Hint>
        <div style={{ marginTop: 6 }}>
          <JsonBlock value={content} maxHeight={360} />
        </div>
      </div>
    </>
  );
}

function toFormRecord(record: TemplateRow): Record<string, unknown> {
  // SaveRequest 收的是 blocks（数组），实体上叫 blocksJson（字符串），这里对齐字段名
  return { ...record, blocks: prettyJson(record.blocksJson), variables: prettyJson(record.variables) };
}

/**
 * 多语言版本管理。
 *
 * 保存接口按 (templateId, locale) upsert，没有 PUT；默认语言版本后端不允许删除，
 * 因此该行不渲染删除按钮，而不是在点击后返回 400。
 */
function TemplateI18nDrawer({
  template,
  canWrite,
  canDelete,
  onClose,
  onChanged,
}: {
  template: TemplateRow | null;
  canWrite: boolean;
  canDelete: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const templateId = template?.id ?? null;
  const [rows, setRows] = useState<I18nRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [nonce, setNonce] = useState(0);
  // undefined=关闭、null=新增、对象=编辑：UpsertModal 把非 null 的 record 一律当编辑处理
  const [editing, setEditing] = useState<Record<string, unknown> | null | undefined>(undefined);
  // 多语言表单与主表单是两套独立的 Form，各自记各自最后聚焦的文本框
  const editors = useRef<EditorTracker>({ name: null, element: null });

  useEffect(() => {
    if (templateId == null) {
      setRows([]);
      return;
    }
    let alive = true;
    setLoading(true);
    get<I18nRow[]>(`/api/v1/msg-templates/${templateId}/i18n`)
      .then((list) => {
        if (alive) {
          setRows(list ?? []);
        }
      })
      .catch(() => {
        if (alive) {
          setRows([]);
        }
      })
      .finally(() => {
        if (alive) {
          setLoading(false);
        }
      });
    return () => {
      alive = false;
    };
  }, [templateId, nonce]);

  const i18nFields: FormField[] = [
    {
      name: 'locale',
      label: '语言',
      required: true,
      readonlyOnEdit: true,
      span: 24,
      placeholder: 'zh-CN / en-US / ja-JP',
      tooltip: '后端按 (模板, 语言) 唯一，同一语言再次保存即为覆盖更新',
    },
    {
      name: PLACEHOLDER_FIELD,
      label: '插入占位符',
      span: 24,
      // 语言版本表单上没有「变量声明」字段，声明的变量从模板本体的 variables 带过来
      component: (
        <PlaceholderInserter editors={editors} fallbackField="contentTemplate" declaredFallback={template?.variables} />
      ),
    },
    {
      name: 'subjectTemplate',
      label: '标题模板',
      type: 'textarea',
      span: 24,
      component: (
        <Input.TextArea
          rows={2}
          className="nx-mono"
          onFocus={(event) => trackFocus(editors, 'subjectTemplate', event.currentTarget)}
        />
      ),
    },
    {
      name: 'contentTemplate',
      label: '正文模板',
      type: 'textarea',
      span: 24,
      tooltip: '占位符与主模板一致：{{name}} 与 ${name}',
      component: (
        <Input.TextArea
          rows={14}
          className="nx-mono"
          onFocus={(event) => trackFocus(editors, 'contentTemplate', event.currentTarget)}
        />
      ),
    },
    {
      name: 'blocks',
      label: '分块定义',
      type: 'json',
      jsonShape: 'array',
      span: 24,
      tooltip: '后端保存时会用这里的值整体覆盖 blocksJson，留空即清空分块',
      component: (
        <Input.TextArea
          rows={5}
          className="nx-mono"
          onFocus={(event) => trackFocus(editors, 'blocks', event.currentTarget)}
        />
      ),
    },
    { name: 'changeNote', label: '变更说明', span: 24, tooltip: '写入版本历史' },
  ];

  const columns: TableColumnsType<I18nRow> = [
    { title: '语言', dataIndex: 'locale', width: 110, render: (value) => <span className="nx-mono">{String(value ?? '-')}</span> },
    { title: '版本', dataIndex: 'currentVersion', width: 70, render: (value) => (value == null ? '-' : `v${String(value)}`) },
    { title: '状态', dataIndex: 'status', width: 90, render: (value) => <StatusTag value={value == null ? null : String(value)} /> },
    { title: '更新时间', dataIndex: 'updatedAt', width: 170, render: (value) => formatTime(value == null ? null : String(value)) },
  ];
  if (canWrite || canDelete) {
    columns.push({
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 130,
      render: (_: unknown, record: I18nRow) => (
        <Space size={2}>
          {canWrite ? (
            <Button
              type="link"
              size="small"
              onClick={() =>
                setEditing({ ...record, blocks: prettyJson(record.blocksJson) })
              }
            >
              编辑
            </Button>
          ) : null}
          {canDelete && record.locale !== template?.defaultLocale ? (
            <ConfirmAction
              title={`删除 ${record.locale ?? ''} 语言版本？`}
              description="删除后该语言回退到模板主语言内容。"
              onConfirm={async () => {
                await del(`/api/v1/msg-templates/i18n/${record.id}`);
                toastSuccess('已删除');
                setNonce((value) => value + 1);
              }}
            >
              删除
            </ConfirmAction>
          ) : null}
        </Space>
      ),
    });
  }

  return (
    <Drawer
      title={template ? `多语言版本 · ${template.name ?? template.code ?? template.id}` : '多语言版本'}
      size={820}
      open={template !== null}
      onClose={onClose}
      destroyOnHidden
    >
      <Toolbar>
        <Hint>主语言内容在模板本体上维护，这里管理额外的语言版本；每次保存都会生成一条版本记录。</Hint>
        <div style={{ flex: 1 }} />
        {canWrite ? (
          <Button type="primary" onClick={() => setEditing(null)}>
            新增语言版本
          </Button>
        ) : null}
      </Toolbar>

      <DataTable<I18nRow>
        source={{ records: rows, loading, pagination: false }}
        columns={columns}
        expandable={{
          expandedRowRender: (record) => (
            <KeyValue
              columns={1}
              items={[
                { label: '标题模板', value: record.subjectTemplate },
                { label: '正文模板', value: <JsonBlock value={record.contentTemplate ?? ''} maxHeight={240} /> },
              ]}
            />
          ),
        }}
      />

      <UpsertModal
        open={editing !== undefined}
        api={`/api/v1/msg-templates/${templateId ?? ''}/i18n`}
        title={editing?.id == null ? '新增语言版本' : '编辑语言版本'}
        fields={i18nFields}
        record={editing}
        transform={(body) => {
          // 占位符插入器是纯界面辅助字段，I18nSaveRequest 上没有它
          const next = { ...body };
          delete next[PLACEHOLDER_FIELD];
          return next;
        }}
        onClose={() => setEditing(undefined)}
        onSaved={() => {
          setNonce((value) => value + 1);
          onChanged();
        }}
      />
    </Drawer>
  );
}

/** 版本历史与回滚：回滚把选中版本的标题/正文写回模板并生成新版本，历史不会丢。 */
function TemplateVersionsDrawer({
  template,
  canRollback,
  onClose,
  onRolledBack,
}: {
  template: TemplateRow | null;
  canRollback: boolean;
  onClose: () => void;
  onRolledBack: () => void;
}) {
  const templateId = template?.id ?? null;
  const table = usePagedTable<VersionRow>(
    async (query) =>
      templateId == null
        ? emptyPage<VersionRow>()
        : get<PageResult<VersionRow>>(`/api/v1/msg-templates/${templateId}/versions`, query),
    { manual: true },
  );

  // 切换模板时回到第 1 页，请求由 usePagedTable 发出；
  // 依赖里不放 table.reload —— 它的引用随页码变化，加入后每次翻页会发出两次请求
  useEffect(() => {
    if (templateId != null) {
      table.resetQuery();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [templateId]);

  const columns: TableColumnsType<VersionRow> = [
    { title: '版本', dataIndex: 'version', width: 70, render: (value) => (value == null ? '-' : `v${String(value)}`) },
    { title: '语言', dataIndex: 'locale', width: 100 },
    { title: '变更说明', dataIndex: 'changeNote', width: 220 },
    { title: '变更人', dataIndex: 'createdBy', width: 120 },
    { title: '变更时间', dataIndex: 'createdAt', width: 170, render: (value) => formatTime(value == null ? null : String(value)) },
  ];
  if (canRollback) {
    columns.push({
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 90,
      render: (_: unknown, record: VersionRow) => (
        <ConfirmAction
          title={`回滚到 v${record.version ?? '?'}${record.locale ? `（${record.locale}）` : ''}？`}
          description="回滚会把该版本的标题与正文写回模板，并生成一个新版本号，历史记录不会丢失。"
          onConfirm={async () => {
            await post(`/api/v1/msg-templates/${templateId}/rollback`, { versionId: record.id });
            toastSuccess('已回滚');
            await table.reload();
            onRolledBack();
          }}
        >
          回滚
        </ConfirmAction>
      ),
    });
  }

  return (
    <Drawer
      title={template ? `版本历史 · ${template.name ?? template.code ?? template.id}` : '版本历史'}
      size={860}
      open={template !== null}
      onClose={onClose}
      destroyOnHidden
    >
      <DataTable<VersionRow>
        source={{
          records: table.records,
          loading: table.loading,
          pagination: table.pagination,
          error: table.error,
          onRetry: table.reload,
        }}
        columns={columns}
        expandable={{
          expandedRowRender: (record) => (
            <KeyValue
              columns={1}
              items={[
                { label: '标题模板', value: record.subjectTemplate },
                { label: '正文模板', value: <JsonBlock value={record.contentTemplate ?? ''} maxHeight={280} /> },
              ]}
            />
          ),
        }}
      />
    </Drawer>
  );
}

/**
 * 消息模板中心。
 *
 * 后端只有 POST 的 upsert（body 带 id 即更新），没有 PUT，所以 CrudPage 不配 fields 与
 * permission.write —— 否则它会渲染一个提交 PUT /{id} 的编辑按钮，必然 405。
 * 新增与编辑改由 toolbarExtra 与 actions 打开 UpsertModal 完成。
 */
export default function MsgTemplatesPage() {
  const { user, hasPermission, isPlatformAdmin } = useSession();
  const [channels, setChannels] = useState<string[]>([]);
  const [scenes, setScenes] = useState<string[]>([]);
  const [form, setForm] = useState<Record<string, unknown> | null | undefined>(undefined);
  const [run, setRun] = useState<RunTarget | null>(null);
  const [i18nOf, setI18nOf] = useState<TemplateRow | null>(null);
  const [versionsOf, setVersionsOf] = useState<TemplateRow | null>(null);
  // CrudPage 只在 toolbarExtra 的上下文里暴露 reload，用 ref 接住给两个抽屉改完后刷新主列表
  const listReload = useRef<(() => void) | null>(null);
  // 主表单里最后聚焦的内容文本框，占位符插入器写它的光标处
  const editors = useRef<EditorTracker>({ name: null, element: null });

  useEffect(() => {
    void get<string[]>('/api/v1/msg-templates/channels')
      .then((list) => setChannels(list ?? []))
      .catch(() => setChannels([]));
    void get<string[]>('/api/v1/msg-templates/scenes')
      .then((list) => setScenes(list ?? []))
      .catch(() => setScenes([]));
  }, []);

  const channelOptions = channels.map((code) => ({ label: labelOf(code, CHANNEL_TEXT), value: code }));
  const sceneOptions = scenes.map((code) => ({ label: labelOf(code, SCENE_TEXT), value: code }));
  const canWrite = hasPermission('template:write');
  // 启动时 TemplateSeedRunner 已经播种过 tenantId=0，平台管理员这里重复播种是幂等的空操作；
  // 租户管理员播种到自己租户，得到的副本可以自行修改（内置模板本体只有平台管理员能改）
  const seedTenantId = isPlatformAdmin ? 0 : user?.tenantId;

  const fields: FormField[] = [
    {
      name: 'code',
      label: '模板编码',
      required: true,
      readonlyOnEdit: true,
      placeholder: 'builtin.email.password-reset',
      tooltip: '业务代码按编码取模板；与平台内置模板同编码时，租户模板优先生效',
    },
    { name: 'name', label: '模板名称', required: true },
    { name: 'channel', label: '渠道', type: 'select', options: channelOptions, required: true, initialValue: 'EMAIL' },
    { name: 'scene', label: '业务场景', type: 'select', options: sceneOptions, required: true, initialValue: 'NOTIFY' },
    { name: 'contentType', label: '内容类型', type: 'select', options: CONTENT_TYPE_OPTIONS, initialValue: 'HTML' },
    {
      name: 'editorMode',
      label: '编辑模式',
      type: 'select',
      options: EDITOR_MODE_OPTIONS,
      initialValue: 'SOURCE',
      tooltip: 'SOURCE 直接维护正文源码；VISUAL 由下方分块 JSON 拼装正文',
    },
    { name: 'defaultLocale', label: '默认语言', placeholder: 'zh-CN', tooltip: '未指定语言时使用的版本' },
    {
      name: PLACEHOLDER_FIELD,
      label: '插入占位符',
      span: 24,
      component: <PlaceholderInserter editors={editors} fallbackField="contentTemplate" />,
    },
    {
      name: 'subjectTemplate',
      label: '标题模板',
      type: 'textarea',
      span: 24,
      component: (
        <Input.TextArea
          rows={2}
          className="nx-mono"
          placeholder="[{{platformName}}] 重置你的登录口令"
          onFocus={(event) => trackFocus(editors, 'subjectTemplate', event.currentTarget)}
        />
      ),
    },
    {
      name: 'contentTemplate',
      label: '正文模板',
      type: 'textarea',
      span: 24,
      tooltip:
        '占位符支持 {{name}}（任意位置）与 ${name}（仅 HTML 标签之外的裸表达式），变量名用上方插入器选取。'
        + '不要写 user.name 这类点路径：后端从不往渲染上下文放 user 对象，{{user.name}} 永远取不到值，'
        + '取不到值的占位符会连花括号一起原样留在收件人看到的正文里',
      component: (
        <Input.TextArea
          rows={16}
          className="nx-mono"
          onFocus={(event) => trackFocus(editors, 'contentTemplate', event.currentTarget)}
        />
      ),
    },
    {
      name: 'blocks',
      label: '分块定义',
      type: 'json',
      jsonShape: 'array',
      span: 24,
      tooltip: '仅 VISUAL 编辑模式生效，留空表示不使用分块',
      component: (
        <Input.TextArea
          rows={6}
          className="nx-mono"
          placeholder='[{"type":"text","content":"你好 {{username}}"}]'
          onFocus={(event) => trackFocus(editors, 'blocks', event.currentTarget)}
        />
      ),
    },
    {
      name: 'variables',
      label: '变量声明',
      type: 'json',
      jsonShape: 'array',
      span: 24,
      rows: 4,
      placeholder: '[{"name":"code","description":"验证码"}]',
      tooltip: '声明后预览与测试发送会自动生成对应的输入框',
    },
    { name: 'smsSignName', label: '短信签名', tooltip: '仅短信渠道生效，留空则用短信通道配置上的默认签名' },
    { name: 'smsTplId', label: '短信模板 ID', tooltip: '仅短信渠道生效，服务商侧审核通过的模板编号' },
    { name: 'inheritBrand', label: '套用品牌样式', type: 'switch', intFlag: true, initialValue: true },
    { name: 'footerEnabled', label: '显示页脚', type: 'switch', intFlag: true, initialValue: true },
    { name: 'unsubscribeEnabled', label: '显示退订链接', type: 'switch', intFlag: true, initialValue: false },
    { name: 'changeNote', label: '变更说明', span: 24, tooltip: '写入版本历史，便于回溯这次改了什么' },
  ];

  const previewTarget = (record: TemplateRow): RunTarget => ({
    key: `preview-${record.id}`,
    title: `预览渲染 · ${record.code ?? record.id}`,
    description:
      '用下面这组样例变量渲染模板，只返回渲染结果、不写发送日志。留空的变量会原样保留占位符，便于定位漏传的字段。',
    api: `/api/v1/msg-templates/${record.id}/preview`,
    okText: '渲染预览',
    fields: [localeField(record), ...variableFields(record)],
    renderResult: renderPreview,
  });

  const testSendTarget = (record: TemplateRow): RunTarget => ({
    key: `test-send-${record.id}`,
    title: `测试发送 · ${record.code ?? record.id}`,
    description: `渠道为 ${labelOf(record.channel, CHANNEL_TEXT)}，将使用该渠道的默认通道配置真实发出，可能产生费用。`,
    api: `/api/v1/msg-templates/${record.id}/test-send`,
    okText: '发送',
    fields: [recipientField(record), localeField(record), ...variableFields(record)],
    confirm: {
      title: '确认真实发送一条测试消息？',
      description:
        '这会通过当前默认通道向填写的收件人真实发出邮件/短信，或写入其站内消息；'
        + '渠道为 Webhook 时，会向填写的那条订阅所登记的回调地址真实投递一次测试事件。',
    },
    renderResult: renderSendOutcome,
  });

  const config: CrudConfig<TemplateRow> = {
    title: '消息模板',
    description: '口令重置、MFA 验证码、账号变更告知、审批待办与访问审查催办都从这里渲染后发出',
    api: '/api/v1/msg-templates',
    permission: { delete: 'template:delete' },
    columns: [
      { title: '模板编码', dataIndex: 'code', width: 230, mono: true },
      { title: '模板名称', dataIndex: 'name', width: 180 },
      { title: '渠道', dataIndex: 'channel', width: 130, render: (value) => labelOf(value == null ? undefined : String(value), CHANNEL_TEXT) },
      { title: '业务场景', dataIndex: 'scene', width: 170, render: (value) => labelOf(value == null ? undefined : String(value), SCENE_TEXT) },
      { title: '内容类型', dataIndex: 'contentType', width: 90 },
      { title: '版本', dataIndex: 'currentVersion', width: 70, render: (value) => (value == null ? '-' : `v${String(value)}`) },
      {
        title: '归属',
        dataIndex: 'tenantId',
        width: 100,
        render: (value) => (Number(value) === 0 ? <Hint>平台内置</Hint> : '租户自定义'),
      },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      { name: 'channel', label: '渠道', type: 'select', options: channelOptions, width: 170 },
      { name: 'scene', label: '业务场景', type: 'select', options: sceneOptions, width: 200 },
    ],
    detailExtra: (record) => [
      { label: '模板 ID', value: record.id },
      { label: '默认语言', value: record.defaultLocale },
      { label: '短信签名 / 模板 ID', value: [record.smsSignName, record.smsTplId].filter(Boolean).join(' / ') },
      { label: '标题模板', value: record.subjectTemplate },
      { label: '正文模板', value: <JsonBlock value={record.contentTemplate ?? ''} maxHeight={400} /> },
      { label: '变量声明', value: <JsonBlock value={prettyJson(record.variables) ?? ''} maxHeight={160} /> },
    ],
    toolbarExtra: ({ reload, hasPermission: allowed }) => {
      listReload.current = reload;
      return (
        <>
          {allowed('template:write') ? (
            <ConfirmAction
              title="播种内置消息模板？"
              description={`幂等操作：写入 ${seedTenantId == null ? '当前租户' : `tenantId=${seedTenantId}`}，已存在的模板编码自动跳过，不会覆盖你已有的修改。`}
              danger={false}
              type="default"
              size="medium"
              onConfirm={async () => {
                const count = await post<number>('/api/v1/msg-templates/seed', undefined, {
                  params: { tenantId: seedTenantId },
                });
                toastSuccess(`播种完成，新增 ${count ?? 0} 个模板`);
                reload();
              }}
            >
              播种内置模板
            </ConfirmAction>
          ) : null}
          {canWrite ? (
            <Button type="primary" onClick={() => setForm(null)}>
              新增模板
            </Button>
          ) : null}
        </>
      );
    },
    actions: [
      { key: 'preview', label: '预览', permission: 'template:read', run: (record) => setRun(previewTarget(record)) },
      {
        key: 'test-send',
        label: '测试发送',
        permission: 'template:send-test',
        run: (record) => setRun(testSendTarget(record)),
      },
      { key: 'i18n', label: '多语言', permission: 'template:read', run: (record) => setI18nOf(record) },
      { key: 'versions', label: '版本', permission: 'template:read', run: (record) => setVersionsOf(record) },
      {
        key: 'edit',
        label: '编辑',
        permission: 'template:write',
        // 平台内置模板（tenant_id=0 且 system_builtin=1）只有平台管理员能改，其他用户点击必定返回 403
        visible: (record) => isPlatformAdmin || !(record.tenantId === 0 && record.systemBuiltin === 1),
        run: (record) => setForm(toFormRecord(record)),
      },
    ],
  };

  return (
    <>
      <CrudPage<TemplateRow> {...config} />

      <UpsertModal
        open={form !== undefined}
        api="/api/v1/msg-templates"
        title={form == null ? '新增模板' : '编辑模板'}
        width={920}
        fields={fields}
        record={form}
        transform={(body) => {
          const next = { ...body };
          // 占位符插入器是纯界面辅助字段，SaveRequest 上没有它
          delete next[PLACEHOLDER_FIELD];
          if (String(next.channel ?? '').toUpperCase() !== 'SMS') {
            delete next.smsSignName;
            delete next.smsTplId;
          }
          return next;
        }}
        onClose={() => setForm(undefined)}
        onSaved={() => setForm(undefined)}
      />

      <RunModal
        key={run?.key}
        open={run !== null}
        title={run?.title ?? ''}
        description={run?.description}
        api={run?.api ?? ''}
        okText={run?.okText ?? '执行'}
        width={760}
        fields={run?.fields ?? []}
        confirm={run?.confirm}
        transform={wrapVariables}
        renderResult={run?.renderResult}
        onClose={() => setRun(null)}
      />

      <TemplateI18nDrawer
        template={i18nOf}
        canWrite={canWrite}
        canDelete={hasPermission('template:delete')}
        onClose={() => setI18nOf(null)}
        onChanged={() => listReload.current?.()}
      />

      <TemplateVersionsDrawer
        template={versionsOf}
        canRollback={canWrite}
        onClose={() => setVersionsOf(null)}
        onRolledBack={() => listReload.current?.()}
      />
    </>
  );
}
