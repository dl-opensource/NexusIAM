import {
  cloneElement,
  isValidElement,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactElement,
  type ReactNode,
} from 'react';
import {
  App as AntdApp,
  Button,
  Col,
  Collapse,
  DatePicker,
  Drawer,
  Form,
  Grid,
  Input,
  InputNumber,
  Modal,
  Row,
  Select,
  Space,
  Splitter,
  Switch,
  Tag,
  type TableColumnsType,
} from 'antd';
import dayjs from 'dayjs';
import { del, get, post, put, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { Hint, JsonBlock, KeyValue, RowActions, rowActionsWidth, StatusTag, TagList, Toolbar, type RowActionItem } from '@/components/ui';
import { useEditorForm } from '@/hooks/useEditorForm';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatDay, formatTime } from '@/utils/format';
import { jsonRule, type JsonShape } from '@/utils/json';

export interface CrudFieldOption {
  label: string;
  value: string | number | boolean;
}

export type CrudFieldType =
  | 'text'
  | 'textarea'
  | 'password'
  | 'number'
  | 'switch'
  | 'select'
  | 'multiselect'
  | 'json'
  | 'date'
  | 'datetime';

export interface CrudField {
  name: string;
  label: string;
  type?: CrudFieldType;
  options?: CrudFieldOption[];
  required?: boolean;
  placeholder?: string;
  /**
   * 字段说明。可以是固定文本，也可以按表单当前值给出。
   *
   * <p>在一个字段的说明中写入所有分支（「支持对象配置的类型……不支持的类型……」），
   * 等于把判断交给管理员：需自行从多套说明中选出与当前选择适用的一套，
   * 选错则会按不适用的规则填写配置。返回 {@code undefined} 表示该档不显示说明。</p>
   */
  tooltip?: string | ((values: FormValues) => string | undefined);
  /** 表单栅格宽度，默认半宽；textarea / json 建议 24 */
  span?: 12 | 24;
  /** 只在新增或只在编辑时出现，如初始口令只在新增时设置 */
  mode?: 'create' | 'edit';
  /**
   * 按表单当前值决定是否渲染本字段。
   *
   * <p>典型用法是「开关关闭时不渲染其下属配置项」：表单值中已包含类型、
   * 数据分类、方向等选择，这里直接据此判断。</p>
   *
   * <p>只是不渲染，<b>不是清值</b>：值仍留在表单 store 中并随提交发出。这有两个后果，
   * 配置方需自行确认：一是在选项之间来回切换时不会丢失已填写的内容；二是隐藏期间的
   * 旧值仍入库，因此后端必须把「不在本次范围内的字段」视为不生效（本项目的
   * {@code autoCreateUser}、{@code reversePushConfig} 等均按此处理）。如需在隐藏时清值，
   * 只能在页面的 {@code transform} 中处理，那属于改写语义，不应由通用组件承担。</p>
   *
   * <p>同理，隐藏字段也不参与校验：{@code required} 仅在其可见时拦截。否则「不选用户同步」
   * 却因用户专属字段未填写而被阻止保存，比不渲染更难理解。</p>
   */
  visible?: (values: FormValues) => boolean;
  /** 编码、用户名这类创建后不应修改的字段 */
  readonlyOnEdit?: boolean;
  initialValue?: unknown;
  /**
   * {@code type: 'json'} 时后端字段的真实形状，默认 {@code 'any'}（只校验是否合法 JSON）。
   *
   * 填写该值才能在提交前拦截形状不符的值：{@code Map<String, Object>} 收到数组时 Jackson 抛
   * {@code HttpMessageNotReadableException}，而 {@code GlobalExceptionHandler} 把
   * {@code e.getMessage()} 原样写入 {@code R.fail(BAD_REQUEST, …)}，管理员在右上角看到的是
   * 一条带内部类名的英文。声明形状即可在浏览器中用中文说明应填写的内容。
   */
  jsonShape?: JsonShape;
  /**
   * 自定义受控控件，如组织树选择器、各类实体下拉；给了它 {@code type} 只参与回填与序列化。
   *
   * <p>{@code readonlyOnEdit} 对自定义控件同样生效：{@link control} 会克隆这个元素并加上
   * {@code disabled}，所以控件必须接受 {@code disabled} 属性（本项目里的共享选择器都接受）。</p>
   */
  component?: ReactNode;
}

export interface CrudFilter {
  name: string;
  label: string;
  type?: 'input' | 'select';
  options?: CrudFieldOption[];
  width?: number;
  /**
   * 自定义筛选控件，给了它就忽略 {@code type} 与 {@code options}。
   *
   * <p>{@code type} 只有 input 与 select 两档，表达不了「远程搜索 + 无权限时降级」：
   * 按用户、应用这类实体筛选（而不是按固定枚举值筛选）必须走这里。
   * 控件用 {@code onChange(undefined)} 表示清空——{@link prune} 只把空串归一成 undefined，
   * 传 null 会被 axios 序列化成 {@code ?name=}，Spring 那边是一个类型不匹配的 400。</p>
   */
  component?: (control: { value: unknown; onChange: (next: unknown) => void; width: number }) => ReactNode;
}

export interface CrudColumn<T> {
  title: string;
  dataIndex: string;
  width?: number;
  /** 后端原样状态码，交给 StatusTag 翻译 */
  status?: boolean;
  time?: boolean;
  /** LocalDate 字段，只显示日期不显示时间 */
  day?: boolean;
  mono?: boolean;
  render?: (value: unknown, record: T) => ReactNode;
}

export interface CrudAction<T> {
  key: string;
  label: string;
  permission?: string;
  danger?: boolean;
  confirm?: { title: ReactNode; description?: ReactNode };
  run: (record: T) => Promise<unknown> | void;
  visible?: (record: T) => boolean;
}

export interface CrudContext {
  reload: () => void;
  hasPermission: (code: string) => boolean;
  /**
   * 当前生效的查询条件（工具栏已提交的 draft 加上 {@link CrudConfig.externalQuery}），不含分页参数。
   *
   * 给「另开一条通道取同一批数据」的按钮用：CSV 导出必须与列表同口径，
   * 否则管理员在左栏选中一个组织、点导出，拿到的却是全租户的名单 ——
   * 而该文件会离开系统。
   */
  query: Record<string, unknown>;
  /** 合并式改写查询条件并回到第 1 页。清空某一项要传 undefined（axios 会跳过它），传 null 会拼成 ?x=null */
  setQuery: (patch: Record<string, unknown>) => void;
}

export interface CrudConfig<T extends object> {
  title: string;
  description?: ReactNode;
  /**
   * 页面级提示条，渲染在正文最上方（工具栏之前）。
   *
   * 给「表单契约来自另一个接口」的页面用：契约读不到时下拉与字段说明全是空的，
   * 新建/编辑根本填不了，必须在页面上显示原因与重试入口。
   * description 只是标题下的一行 13px 灰字，装不下 Alert；toolbarExtra 是按钮行，同样不合适。
   */
  notice?: ReactNode;
  /** 后端基路径，如 /api/v1/users；列表 GET、新增 POST、编辑 PUT /{id}、删除 DELETE /{id} */
  api: string;
  /**
   * 缺 write 时不渲染新增与编辑，缺 delete 时不渲染删除。
   *
   * <p>{@code create}/{@code update} 用于「后端把新建与编辑拆成两个独立权限码」的资源
   * （角色、权限点即如此：{@code role:create} 与 {@code role:update} 分别控制），
   * 单个 write 槽无法表达这种拆分。缺省时回落到 write，因此绝大多数页面无需配置这两项。</p>
   */
  permission?: { write?: string; create?: string; update?: string; delete?: string };
  /**
   * 逐行收紧编辑：返回 false 即不渲染该行的编辑按钮。
   * 用于列表中混有平台级记录（tenant_id=0）的资源：后端只允许平台管理员修改它们，
   * 前端提前不渲染，避免租户管理员填完整个表单后才被 403 拒绝。
   */
  rowEditable?: (record: T) => boolean;
  /** 逐行收紧删除，语义同 {@link CrudConfig.rowEditable} */
  rowDeletable?: (record: T) => boolean;
  rowKey?: string;
  columns: CrudColumn<T>[];
  fields?: CrudField[];
  filters?: CrudFilter[];
  actions?: CrudAction<T>[];
  toolbarExtra?: (context: CrudContext) => ReactNode;
  /**
   * 左侧固定栏，与工具栏、表格左右分栏并排（组织树这类「先选范围、再查看名单」的页面使用）。
   *
   * 刻意不是 render prop：左栏修改筛选条件通过 {@link CrudConfig.externalQuery} 即可。
   * 再传入 context 会增加一条可直接 setQuery 的路径，两条路径同时修改查询条件时
   * 生效结果取决于渲染顺序，难以定位。
   */
  sidebar?: ReactNode;
  /** 左侧栏宽度（px），默认 {@link SIDEBAR_WIDTH} */
  sidebarWidth?: number;
  /**
   * 页面自身持有的查询条件，每次请求都带上（左栏选中的组织即由此传入）。
   *
   * <p>与 {@code filters} 的区别是它不由工具栏的 draft 管理：「重置」只清除工具栏中的输入框，
   * 不影响该条件。否则左栏仍高亮某个组织而列表已回到全租户，界面与数据不一致。</p>
   *
   * <p>变化时自动回到第 1 页重新拉取。清空某一项须传 {@code undefined} 而不是删除键：
   * 同步采用浅合并，删键等于「该项不修改」，已生效的旧值会持续留在查询中。</p>
   */
  externalQuery?: Record<string, unknown>;
  /** 后端 PageQuery.keyword，默认开启 */
  searchable?: boolean;
  /** 后端 GET 返回 List 而非 PageResult 时置 false，表格不分页 */
  paged?: boolean;
  pageSize?: number;
  defaultQuery?: Record<string, unknown>;
  createText?: string;
  /** 表单值 → 请求体 */
  transform?: (values: Record<string, unknown>, mode: 'create' | 'edit', record?: T) => unknown;
  /** 记录 → 表单初值 */
  toFormValue?: (record: T) => Record<string, unknown>;
  /** 详情抽屉里补充的只读项 */
  detailExtra?: (record: T) => { label: string; value?: ReactNode }[];
}

/**
 * 表单值。
 *
 * <p>导出给页面用：{@link CrudField.visible} 与 {@link CrudField.tooltip} 拿到的就是它，
 * 页面不必再自己声明一份索引签名。</p>
 */
export type FormValues = Record<string, unknown>;

/** 左侧栏默认宽度：够放「事业部（编码）」这样的节点标题，又不至于把表格挤到横向滚动 */
const SIDEBAR_WIDTH = 268;

/**
 * 通用资源页：一份声明式配置 = 一个带筛选、分页、增删改查与详情抽屉的管理页面。
 *
 * <p>三十多个管理模块的列表页长得几乎一样，逐页手写会把同一套分页/权限/表单逻辑抄三十遍，
 * 抄错一处就是一个线上 Bug。这里把共性收进组件，页面文件只描述"这个资源有哪些列、
 * 哪些字段、哪些操作"；确实特殊的页面（策略编辑器、品牌预览、审计检索）不用它，
 * 自己写。</p>
 *
 * <p>权限判定与后端 ApiAccessRules 用的是同一套编码：没有对应权限就不渲染新增、编辑、删除按钮，
 * 而不是渲染出来再等后端 403。新增与编辑可以是两个不同的码（见 {@link CrudConfig.permission}）。</p>
 */
export function CrudPage<T extends object>(config: CrudConfig<T>) {
  const { hasPermission } = useSession();
  const { modal } = AntdApp.useApp();
  const [form, shouldSyncForm] = useEditorForm<FormValues>();
  const [editing, setEditing] = useState<{ mode: 'create' | 'edit'; record?: T } | null>(null);
  const [detail, setDetail] = useState<T | null>(null);
  const [saving, setSaving] = useState(false);
  const [draft, setDraft] = useState<FormValues>({});
  const [running, setRunning] = useState<string | null>(null);
  /** 表单是否被修改过（含只改了一个字符）：关闭前据此决定是否拦截 */
  const [touched, setTouched] = useState(false);
  /** 表单当前值的镜像，只服务于 {@link CrudField.visible} 与函数式 tooltip */
  const [liveValues, setLiveValues] = useState<FormValues>({});
  /** 窄屏折叠面板的展开态；宽屏使用 grid 分栏，该值不参与渲染 */
  const [sideOpen, setSideOpen] = useState(false);
  const screens = Grid.useBreakpoint();
  // 用 === false 而不是 !screens.lg：首帧 screens 可能还是空对象，
  // 取反会让宽屏先闪一下折叠态再弹回分栏
  const narrow = screens.lg === false;

  const rowKey = config.rowKey ?? 'id';
  const fields = config.fields ?? [];
  const canWrite = !config.permission?.write || hasPermission(config.permission.write);
  // create/update 槽缺省时回落到 canWrite，所以只配了 write 的页面行为与从前完全一致
  const canCreate = config.permission?.create ? hasPermission(config.permission.create) : canWrite;
  const canUpdate = config.permission?.update ? hasPermission(config.permission.update) : canWrite;
  const canDelete = !config.permission?.delete || hasPermission(config.permission.delete);
  const creatable = canCreate && fields.length > 0;
  const editable = canUpdate && fields.length > 0;
  // 没有联动判据与动态说明的页面不应为该镜像重渲染：三十多个列表页里，
  // 只有身份源这类「选项决定下面出现什么」的表单需要跟着输入重算
  const dynamicFields = fields.some(
    (field) => field.visible !== undefined || typeof field.tooltip === 'function',
  );

  /**
   * 每次打开弹窗时把表单 store 对齐到本次应该有的值。
   *
   * <p>不能用 {@code <Form initialValues>} 传记录值：rc-motion 的 asyncVisible 只有首次打开时是
   * undefined，之后每次重开都会把弹窗内容**推迟一个 commit** 再挂载（useStatus.js:255 的
   * {@code asyncVisible ?? visible}）。于是这个 effect 跑在 {@code <Form>} 重挂载之前，而
   * {@code resetFields()} 按 FormStore 自身的 initialValues 回填 ——
   * {@code destroyForm(clearOnDestroy)} 清 store 却不清 initialValues，该值仍是上一条编辑过的记录。
   * 紧接着 {@code <Form>} 挂载执行 {@code setInitialValues(新值, init=true)}，做的是
   * {@code merge(新值, store)}，旧 store 会覆盖新值：新增窗口中即出现上一次编辑的数据。</p>
   *
   * <p>所以这里让 FormStore 的 initialValues 恒为空对象，记录值一律用 setFieldsValue 显式写入。
   * 这样 resetFields() 无论跑在挂载前还是挂载后都只会得到空 store，
   * 挂载时那次 {@code merge({}, store)} 也不可能把旧数据带回来 —— 结果与挂载时序无关。
   * 关闭时（editing 为 null）同样跑一遍 resetFields，把口令明文和上次提交失败留下的校验红字清掉。</p>
   *
   * <p>用 useLayoutEffect 而非 useEffect：后者在绘制后才跑，会闪一帧旧数据。</p>
   */
  useLayoutEffect(() => {
    if (!shouldSyncForm(editing !== null)) {
      return;
    }
    form.resetFields();
    setTouched(false);
    if (editing) {
      // setFieldsValue 的形参是 RecursivePartial<T>，索引签名要求 {} | undefined；
      // 而这里的值直接来自后端记录，类型上只能是 unknown，在这一个调用点做窄化断言。
      const next = formValues(editing, fields, config.toFormValue) as Parameters<typeof form.setFieldsValue>[0];
      form.setFieldsValue(next);
      // 与回填写在同一个 layout effect 里：visible 读取的是该镜像，放到 useEffect 里做
      // 会先按空值渲染一帧 —— 弹窗刚打开时那些「选了类型才出现」的字段会闪一下再消失。
      // getFieldsValue(true) 取整个 store（含尚未渲染的字段），不受 Form 的挂载时序影响。
      setLiveValues({ ...(form.getFieldsValue(true) as FormValues) });
    } else {
      setLiveValues({});
    }
    // fields 与 config.toFormValue 故意不入依赖：页面的 config 每次渲染都是新对象，
    // 加入后会使本 effect 在每次重渲染时重跑，用户正在输入的内容会被 resetFields 清除
    // （提交时 setSaving(true) 就会触发一次重渲染）。editing 变化那一帧的闭包里已经是最新定义。
  }, [editing, form, shouldSyncForm]);

  const table = usePagedTable<T, FormValues>(
    async (query) => {
      if (config.paged === false) {
        const list = await get<T[]>(config.api, query);
        const records = list ?? [];
        return { records, total: records.length, pageNum: 1, pageSize: records.length || 1, pages: 1 };
      }
      return get<PageResult<T>>(config.api, query);
    },
    // 外置条件一并作为初始查询：首次加载即需带上左栏已选定的范围，不能先拉取全量再补一次
    { pageSize: config.pageSize ?? 20, query: { ...config.defaultQuery, ...config.externalQuery } },
  );

  /**
   * 外置条件变化时同步进查询状态（{@code setQuery} 同时把页码重置为第 1 页：
   * 切换组织后仍停在第 5 页，通常得到一张空表）。
   *
   * <p>比较基准是 JSON 串而不是对象本身：页面的 config 每次渲染都是新对象，
   * 把 externalQuery 直接放进依赖会使该 effect 每帧执行，而 setQuery 每次都构造新的
   * query 对象 → load 重算 → 再触发一次请求，首屏即开始无限拉取。</p>
   *
   * <p>用 ref 记录「已应用过哪个 key」而不是「是否为首次执行」：StrictMode 会把挂载时的
   * effect 执行两遍，按次数跳过只能阻止第一遍，第二遍仍会多发一次请求。按 key 比较则两遍都跳过，
   * 而首次挂载的条件已由上面的初始 query 带上。</p>
   */
  const externalKey = JSON.stringify(config.externalQuery ?? null);
  const appliedExternalKey = useRef(externalKey);
  useEffect(() => {
    if (appliedExternalKey.current === externalKey) {
      return;
    }
    appliedExternalKey.current = externalKey;
    table.setQuery({ ...(config.externalQuery ?? {}) });
    // config.externalQuery 与 table.setQuery 故意不入依赖，理由见上；变化那一帧的闭包里已经是最新值
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [externalKey]);

  const context: CrudContext = {
    reload: table.reload,
    hasPermission,
    query: table.query,
    setQuery: table.setQuery,
  };

  /*
   * 已生效的筛选条件回显为一排可关闭的标签。
   *
   * 工具栏中的输入框是 draft，点击「查询」才生效，两者会不一致：管理员修改输入框后未点查询，
   * 或翻页后忘记已应用的筛选条件，屏幕上就只有一张看似全量的表。显示**实际发给后端的**
   * 条件，且每个标签可单独移除，这是分页表格中最易遗漏的一处状态可见性。
   *
   * defaultQuery / externalQuery 的键刻意排除：它们不由工具栏管理（左栏选中的组织即由此传入），
   * 在此提供可移除的标签等于增加第二条修改查询条件的路径，移除后左栏仍高亮该组织。
   */
  const filterLabels = new Map<string, string>([
    ['keyword', '关键字'],
    ...(config.filters ?? []).map((filter) => [filter.name, filter.label] as [string, string]),
  ]);
  const pinnedKeys = new Set([
    ...Object.keys(config.defaultQuery ?? {}),
    ...Object.keys(config.externalQuery ?? {}),
  ]);
  const chips = Object.entries(table.query)
    .filter(([key, value]) => filterLabels.has(key) && !pinnedKeys.has(key) && !blank(value))
    .map(([key, value]) => ({
      key,
      label: filterLabels.get(key) as string,
      text: chipText(value, config.filters?.find((filter) => filter.name === key)?.options),
    }));

  const resetFilters = () => {
    setDraft({});
    // 外置条件要跟着一起塞回去：resetQuery 是整体替换，
    // 遗漏即会把左栏上仍高亮的组织从查询中清除
    table.resetQuery({ ...config.defaultQuery, ...config.externalQuery });
  };

  const dropChip = (key: string) => {
    // 键留着、值置 undefined：setQuery 是浅合并，删键等于「这一项不改」
    table.setQuery({ [key]: undefined });
    setDraft((previous) => ({ ...previous, [key]: undefined }));
  };

  /**
   * 关闭编辑弹窗。提交在飞的时候不许关；表单动过就先问一句。
   *
   * <p>confirmLoading 只管住确定按钮，X、Esc、取消都还能点。身份源这类表单有二十多个字段，
   * 填写途中误按 Esc 即全部丢失，而弹窗是 destroyOnHidden 的，表单 store 也一并清除。</p>
   */
  const closeEditor = () => {
    if (saving) {
      return;
    }
    if (!touched) {
      setEditing(null);
      return;
    }
    modal.confirm({
      title: '放弃未保存的修改？',
      content: '表单里有尚未保存的内容，关闭后会丢失。',
      okText: '放弃修改',
      okButtonProps: { danger: true },
      cancelText: '继续编辑',
      onOk: () => setEditing(null),
    });
  };

  const columns = useMemo<TableColumnsType<T>>(() => {
    const built: TableColumnsType<T> = config.columns.map((column) => ({
      title: column.title,
      dataIndex: column.dataIndex,
      width: column.width,
      render: (value: unknown, record: T) => renderCell(column, value, record),
    }));

    const actions = (config.actions ?? []).filter(
      (action) => !action.permission || hasPermission(action.permission),
    );
    if (editable || canDelete || actions.length > 0) {
      const itemsOf = (record: T): RowActionItem[] => {
        const items: RowActionItem[] = [
          { key: '__detail', label: '详情', onSelect: () => setDetail(record) },
        ];
        if (editable && (config.rowEditable?.(record) ?? true)) {
          items.push({ key: '__edit', label: '编辑', onSelect: () => setEditing({ mode: 'edit', record }) });
        }
        actions.forEach((action) => {
          if (action.visible && !action.visible(record)) {
            return;
          }
          items.push({
            key: action.key,
            label: action.label,
            danger: action.danger,
            loading: running === actionKey(record, rowKey, action.key),
            confirm: action.confirm,
            onSelect: () => runAction(action, record),
          });
        });
        if (canDelete && (config.rowDeletable?.(record) ?? true)) {
          items.push({
            key: '__delete',
            label: '删除',
            danger: true,
            confirm: {
              title: `确认删除「${recordLabel(record, config.columns, rowKey)}」？`,
              description: '删除后不可恢复。',
            },
            onSelect: async () => {
              await del(`${config.api}/${encodeURIComponent(String(idOf(record, rowKey)))}`);
              toastSuccess('已删除');
              await table.reload();
            },
          });
        }
        return items;
      };
      built.push({
        title: '操作',
        key: '__actions',
        fixed: 'right',
        width: rowActionsWidth(table.records.map((record) => itemsOf(record).length)),
        render: (_: unknown, record: T) => <RowActions items={itemsOf(record)} />,
      });
    }
    return built;
    // table.reload 由 usePagedTable 用 useCallback 稳定持有
  }, [config, editable, canDelete, hasPermission, running, rowKey, table]);

  const runAction = async (action: CrudAction<T>, record: T) => {
    const key = actionKey(record, rowKey, action.key);
    setRunning(key);
    try {
      await action.run(record);
      await table.reload();
    } catch {
      // axios 拦截器已经弹出错误提示，这里只负责把 loading 收掉
    } finally {
      setRunning(null);
    }
  };

  /**
   * 字段是否因「只在新增 / 只在编辑」而不出现在本次弹窗里。
   *
   * <p>与 {@link CrudField.visible} 是两回事：这里的值根本不属于本次编辑的对象
   * （如初始口令只在创建时给），提交时必须剔除；visible 隐掉的只是当前用不上，值要保留。</p>
   */
  const modeHidden = (field: CrudField) =>
    editing?.mode === 'create' ? field.mode === 'edit' : field.mode === 'create';

  const visibleFields = fields.filter(
    (field) => !modeHidden(field) && (field.visible ? field.visible(liveValues) : true),
  );

  const submit = async () => {
    if (!editing) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    // 取值刻意不用 validateFields() 的返回值：它只含「已渲染」的字段（rc-field-form 按
    // fieldEntities 收集 namePath），被 visible 隐藏掉的字段值会在这里静默丢掉，
    // 而后端 PUT 是全量覆盖 —— 一次按选择隐藏字段即等于清空库中的该段配置。
    // 校验仍用上面的 validateFields：隐藏字段本来就不该拦住保存。
    const merged = { ...(form.getFieldsValue(true) as FormValues) };
    // 但 mode 过滤掉的字段要剔除：它们不属于本次编辑的对象（如初始口令），
    // 留在 store 里可能是上一条记录的值，不剔除就会在错误的时机发出去
    fields.forEach((field) => {
      if (modeHidden(field)) {
        delete merged[field.name];
      }
    });
    const payload = toPayload(merged, fields);
    if (payload == null) {
      return;
    }
    setSaving(true);
    try {
      const body = config.transform ? config.transform(payload, editing.mode, editing.record) : payload;
      if (editing.mode === 'create') {
        await post(config.api, body);
        toastSuccess('创建成功');
      } else {
        await put(`${config.api}/${encodeURIComponent(String(idOf(editing.record, rowKey)))}`, body);
        toastSuccess('保存成功');
      }
      setEditing(null);
      await table.reload();
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setSaving(false);
    }
  };

  const detailItems = detail
    ? [
        ...config.columns.map((column) => ({
          label: column.title,
          value: renderCell(column, valueOf(detail, column.dataIndex), detail),
        })),
        ...(config.detailExtra ? config.detailExtra(detail) : []),
      ]
    : [];

  // 工具栏与表格是一个整体：有左栏时它们一起挪到右半边，没有左栏时原样占满整行。
  // 抽成变量而不是把 Row/Col 无条件套在所有页面上 —— 那会给三十多个列表页平白添两层
  // flex 容器，负外边距与栅格内边距虽然相互抵消，但逐页核对像素不可行。
  const list = (
    <>
      <Toolbar>
        {config.searchable !== false ? (
          <Input.Search
            allowClear
            placeholder="关键字搜索"
            style={{ width: 220 }}
            loading={table.loading}
            value={(draft.keyword as string) ?? ''}
            onChange={(event) => setDraft({ ...draft, keyword: event.target.value })}
            onSearch={() => table.setQuery(prune(draft))}
          />
        ) : null}
        {(config.filters ?? []).map((filter) => {
          const width = filter.width ?? 160;
          if (filter.component) {
            return (
              <span key={filter.name}>
                {filter.component({
                  value: draft[filter.name],
                  onChange: (next) => setDraft({ ...draft, [filter.name]: next }),
                  width,
                })}
              </span>
            );
          }
          return filter.type === 'select' ? (
            <Select
              key={filter.name}
              allowClear
              placeholder={filter.label}
              style={{ width }}
              options={filter.options}
              value={draft[filter.name] as string | undefined}
              onChange={(value) => setDraft({ ...draft, [filter.name]: value })}
            />
          ) : (
            <Input
              key={filter.name}
              allowClear
              placeholder={filter.label}
              style={{ width }}
              value={(draft[filter.name] as string) ?? ''}
              onChange={(event) => setDraft({ ...draft, [filter.name]: event.target.value })}
              onPressEnter={() => table.setQuery(prune(draft))}
            />
          );
        })}
        <Button onClick={() => table.setQuery(prune(draft))}>查询</Button>
        <Button
          onClick={resetFilters}
          disabled={chips.length === 0 && !Object.values(draft).some((value) => !blank(value))}
        >
          重置
        </Button>
        <div className="nx-toolbar-actions">
          {config.toolbarExtra?.(context)}
          {creatable ? (
            <Button type="primary" onClick={() => setEditing({ mode: 'create' })}>
              {config.createText ?? '新增'}
            </Button>
          ) : null}
        </div>
      </Toolbar>

      {chips.length > 0 ? (
        <div className="nx-chipbar">
          <span className="nx-chipbar-label">已筛选</span>
          <Space size={[6, 6]} wrap>
            {chips.map((chip) => (
              <Tag
                key={chip.key}
                closable
                onClose={(event) => {
                  // 关闭标签只移除该条件，不使用 antd 的隐藏动画：条件变了整张表都要重拉，
                  // 留一个淡出的空标签在原位反而像是没生效
                  event.preventDefault();
                  dropChip(chip.key);
                }}
                style={{ marginInlineEnd: 0 }}
              >
                <span className="nx-chipbar-key">{chip.label}</span>
                {chip.text}
              </Tag>
            ))}
          </Space>
          <Button type="link" size="small" onClick={resetFilters}>
            清空
          </Button>
        </div>
      ) : null}

      <DataTable<T>
        source={{
          records: table.records,
          loading: table.loading,
          pagination: config.paged === false ? false : table.pagination,
          error: table.error,
          onRetry: table.reload,
        }}
        rowKey={rowKey}
        columns={columns}
        emptyHint={
          chips.length > 0
            ? '当前筛选条件下没有匹配的记录，请放宽或清空条件后重新查询。'
            : '该列表尚无任何记录。'
        }
        emptyAction={
          chips.length > 0 ? (
            <Button size="small" onClick={resetFilters}>
              清空筛选
            </Button>
          ) : creatable ? (
            <Button size="small" type="primary" onClick={() => setEditing({ mode: 'create' })}>
              {config.createText ?? '新增'}
            </Button>
          ) : null
        }
      />
    </>
  );

  return (
    <PageContainer title={config.title} description={config.description}>
      {config.notice ? <div style={{ marginBottom: 12 }}>{config.notice}</div> : null}
      {config.sidebar ? (
        narrow ? (
          /*
           * 窄屏把左栏收进折叠面板。组织树面板连搜索带说明约 560px 高，直接堆在列表上方
           * 会把表格整个推到首屏之外 —— 而这页的主体是名单，不是那棵树。折叠头常驻，
           * 需要缩小范围时展开，选择后收起，表格随即恢复可见。
           */
          <>
            <Collapse
              ghost
              size="small"
              className="nx-crud-side-collapse"
              activeKey={sideOpen ? ['side'] : []}
              onChange={(keys) => setSideOpen(keys.length > 0)}
              items={[{ key: 'side', label: '筛选范围', children: config.sidebar }]}
            />
            {list}
          </>
        ) : (
          /*
           * 宽屏用 Splitter 而不是 Row/Col：Row 默认 flex-wrap: wrap，右栏 flex="auto" 的
           * flex-basis 是内容固有宽度，带 scroll={{x:'max-content'}} 的表格固有宽度可达上千
           * 像素，加上左栏即超出容器，flex 会换行，分栏变成上下堆叠。Splitter 为每个面板
           * 计算确定的 flex-basis，右栏再固定 minWidth:0，表格不会撑宽面板。
           *
           * 分界线可拖动：组织树深至四五层时 268px 会截断部门名，而名单列较少的页面需要
           * 把宽度让给表格。由用户自行确定优于预设固定值。左栏内容自带定高，
           * 面板被拉高也只是下方留白，树本身不会随之变形。
           */
          <Splitter className="nx-crud-split">
            <Splitter.Panel
              defaultSize={config.sidebarWidth ?? SIDEBAR_WIDTH}
              min={200}
              max={440}
            >
              {config.sidebar}
            </Splitter.Panel>
            <Splitter.Panel min="35%" style={{ minWidth: 0 }}>
              {list}
            </Splitter.Panel>
          </Splitter>
        )
      ) : (
        list
      )}

      <Modal
        title={editing?.mode === 'create' ? config.createText ?? '新增' : '编辑'}
        open={editing !== null}
        onCancel={closeEditor}
        onOk={() => void submit()}
        confirmLoading={saving}
        cancelButtonProps={{ disabled: saving }}
        closable={!saving}
        keyboard={!saving}
        okText="保存"
        cancelText="取消"
        width={760}
        destroyOnHidden
        mask={{ closable: false }}
        /*
         * 正文自己滚。身份源、登录页这类表单有二十多个字段，不限制高度时弹窗整体超过视口，
         * 而 antd 的弹窗是定在页面上的 —— 底部「保存 / 取消」会被推到屏幕外，
         * 表单填完了却找不到提交按钮。100vh 减去顶距、标题栏与按钮行的高度。
         */
        styles={{ body: { maxHeight: 'calc(100vh - 260px)', overflowY: 'auto', paddingTop: 8 } }}
      >
        {/* 不给 initialValues：FormStore 自己会存一份，且 clearOnDestroy 清 store 时不清它，
            留着就会在下次打开时被 merge 回来。值统一由上面的 useLayoutEffect 写入。

            刻意不给 clearOnDestroy：它挂在 Form 卸载上，而 StrictMode 会把首次挂载演成
            mount → unmount → mount，那次模拟卸载正好发生在回填之后，把整份记录清成空 store ——
            三十多个列表页第一次点「编辑」弹出的都是一张空表单，第二次才正常。
            口令明文不留在 store 中由关闭时的 resetFields() 保证：
            Form 没有 initialValues，resetFields 即把 store 清成 {}。 */}
        <Form
          form={form}
          layout="vertical"
          // 长表单中第一个报错字段常常已滚出视野，仅恢复按钮可点击会使用户自行查找错误提示
          scrollToFirstError={{ block: 'center' }}
          // setFieldsValue 不触发 onValuesChange，回填值由上面的 useLayoutEffect 直接写入镜像；
          // 这里只接收用户输入。无联动需求的页面跳过镜像重算，避免每次按键触发整页重渲染。
          onValuesChange={() => {
            setTouched(true);
            if (dynamicFields) {
              setLiveValues({ ...(form.getFieldsValue(true) as FormValues) });
            }
          }}
        >
          <Row gutter={16}>
            {visibleFields.map((field) => (
              <Col span={field.span ?? 12} key={field.name}>
                <Form.Item
                  name={field.name}
                  label={field.label}
                  tooltip={
                    typeof field.tooltip === 'function' ? field.tooltip(liveValues) : field.tooltip
                  }
                  valuePropName={field.type === 'switch' ? 'checked' : 'value'}
                  rules={rulesOf(field)}
                >
                  {control(field, editing?.mode === 'edit')}
                </Form.Item>
              </Col>
            ))}
          </Row>
        </Form>
      </Modal>

      <Drawer
        title={detail ? `详情 · ${recordLabel(detail, config.columns, rowKey)}` : '详情'}
        size={720}
        open={detail !== null}
        onClose={() => setDetail(null)}
        destroyOnHidden
        // 看完详情就地改：抽屉里认出要改哪一条，再关掉、回表里找同一行、点编辑，是三步冤枉路
        extra={
          detail && editable && (config.rowEditable?.(detail) ?? true) ? (
            <Button
              size="small"
              type="primary"
              onClick={() => {
                const record = detail;
                setDetail(null);
                setEditing({ mode: 'edit', record });
              }}
            >
              编辑
            </Button>
          ) : null
        }
      >
        {detail ? (
          <>
            <KeyValue items={detailItems} columns={2} />
            <div style={{ marginTop: 20 }}>
              <Hint>原始数据</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={detail} />
              </div>
            </div>
          </>
        ) : null}
      </Drawer>
    </PageContainer>
  );
}

function control(field: CrudField, isEdit: boolean) {
  const disabled = isEdit && field.readonlyOnEdit;
  if (field.component) {
    // 自定义控件同样要服从 readonlyOnEdit：联邦的本端/对端租户就是建好不该改的，
    // 而 control 原样返回 component 时它仍能编辑，那一层保护等于没写
    return isValidElement(field.component)
      ? cloneElement(field.component as ReactElement<{ disabled?: boolean }>, { disabled })
      : field.component;
  }
  switch (field.type) {
    case 'textarea':
      return <Input.TextArea rows={4} disabled={disabled} placeholder={field.placeholder} />;
    case 'json':
      return <Input.TextArea rows={6} className="nx-mono" disabled={disabled} placeholder={field.placeholder} />;
    case 'password':
      return <Input.Password autoComplete="new-password" disabled={disabled} placeholder={field.placeholder} />;
    case 'number':
      return <InputNumber style={{ width: '100%' }} disabled={disabled} placeholder={field.placeholder} />;
    case 'date':
      return <DatePicker style={{ width: '100%' }} format="YYYY-MM-DD" disabled={disabled} placeholder={field.placeholder} />;
    case 'datetime':
      return (
        <DatePicker
          style={{ width: '100%' }}
          showTime
          format="YYYY-MM-DD HH:mm:ss"
          disabled={disabled}
          placeholder={field.placeholder}
        />
      );
    case 'switch':
      return <Switch disabled={disabled} />;
    case 'select':
      return <Select allowClear options={field.options} disabled={disabled} placeholder={field.placeholder} />;
    case 'multiselect':
      return (
        <Select mode="multiple" allowClear options={field.options} disabled={disabled} placeholder={field.placeholder} />
      );
    default:
      return <Input allowClear disabled={disabled} placeholder={field.placeholder} />;
  }
}

function rulesOf(field: CrudField) {
  const rules: { required?: boolean; message?: string; validator?: (_: unknown, value: unknown) => Promise<void> }[] = [];
  if (field.required) {
    rules.push({ required: true, message: `请填写${field.label}` });
  }
  if (field.type === 'json') {
    rules.push(jsonRule(field.label, field.jsonShape));
  }
  return rules;
}

/**
 * 本次打开弹窗时表单应该有的值：新增取各字段声明的 initialValue，编辑取记录本身。
 *
 * <p>结果由上面的 useLayoutEffect 通过 {@code setFieldsValue} 写进 store，而不是走
 * {@code <Form initialValues>} —— 后者会被 FormStore 长期持有，跨弹窗复用同一份 store 时
 * 把上一次的值带回来。这里只负责算「应该是什么值」，不负责时序。</p>
 */
function formValues<T extends object>(
  editing: { mode: 'create' | 'edit'; record?: T } | null,
  fields: CrudField[],
  toFormValue?: (record: T) => FormValues,
): FormValues {
  if (!editing) {
    return {};
  }
  if (editing.mode === 'create') {
    const initial: FormValues = {};
    fields.forEach((field) => {
      if (field.initialValue !== undefined) {
        initial[field.name] = field.initialValue;
      }
    });
    return initial;
  }
  const record = editing.record;
  if (record == null) {
    return {};
  }
  const source = toFormValue ? toFormValue(record) : (record as unknown as FormValues);
  const values: FormValues = {};
  fields.forEach((field) => {
    const raw = source[field.name];
    if (raw == null) {
      return;
    }
    if (field.type === 'json') {
      values[field.name] = typeof raw === 'string' ? raw : JSON.stringify(raw, null, 2);
    } else if (field.type === 'switch') {
      // 后端普遍用 0/1 存布尔
      values[field.name] = raw === true || raw === 1 || raw === '1';
    } else if (field.type === 'multiselect') {
      values[field.name] = Array.isArray(raw) ? raw : String(raw).split(',').filter((part) => part !== '');
    } else if (field.type === 'date' || field.type === 'datetime') {
      const parsed = dayjs(String(raw));
      if (parsed.isValid()) {
        values[field.name] = parsed;
      }
    } else {
      values[field.name] = raw;
    }
  });
  return values;
}

/** json 字段回填成对象，multiselect 回填成逗号串，日期回填成后端能解析的字符串。 */
function toPayload(values: FormValues, fields: CrudField[]): FormValues | null {
  const result: FormValues = { ...values };
  for (const field of fields) {
    const raw = result[field.name];
    if (field.type === 'json' && typeof raw === 'string') {
      if (raw.trim() === '') {
        result[field.name] = null;
        continue;
      }
      try {
        result[field.name] = JSON.parse(raw);
      } catch {
        return null;
      }
    }
    if (field.type === 'multiselect' && Array.isArray(raw)) {
      result[field.name] = raw.join(',');
    }
    if (field.type === 'switch') {
      result[field.name] = raw === true;
    }
    if (field.type === 'date' || field.type === 'datetime') {
      // 未填写过则不写入：被 visible 隐藏的日期字段从未渲染，写成 null 等于
      // 替管理员清空库中该列；用户在可见状态下清空（allowClear 后是 null）仍发 null
      if (raw === undefined) {
        continue;
      }
      result[field.name] = dayjs.isDayjs(raw) && raw.isValid()
        ? raw.format(field.type === 'date' ? 'YYYY-MM-DD' : 'YYYY-MM-DDTHH:mm:ss')
        : null;
    }
  }
  return result;
}

function renderCell<T>(column: CrudColumn<T>, value: unknown, record: T): ReactNode {
  if (column.render) {
    return column.render(value, record);
  }
  if (column.status) {
    return <StatusTag value={value == null ? null : String(value)} />;
  }
  if (column.time) {
    return (
      <span style={{ whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>
        {value == null || value === '' ? <span className="nx-faint">-</span> : formatTime(String(value))}
      </span>
    );
  }
  if (column.day) {
    return (
      <span style={{ whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>
        {value == null || value === '' ? <span className="nx-faint">-</span> : formatDay(String(value))}
      </span>
    );
  }
  if (value == null || value === '') {
    return <span className="nx-faint">-</span>;
  }
  if (typeof value === 'boolean') {
    return value ? '是' : '否';
  }
  if (Array.isArray(value)) {
    return <TagList values={value.map((item) => String(item))} max={4} />;
  }
  if (typeof value === 'object') {
    return <Hint>{JSON.stringify(value)}</Hint>;
  }
  if (column.mono) {
    return <span className="nx-mono">{String(value)}</span>;
  }
  return String(value);
}

function valueOf(record: object, name: string): unknown {
  return (record as FormValues)[name];
}

/**
 * 删除确认中标识该记录所用的文字。
 *
 * <p>取第一个「没有自定义 render」的列在本行的原值：头像、预览这类列的 dataIndex 存的是 URL，
 * 读出无意义；而各页的首个纯文本列恰好是编码 / 名称 / 域名这类识别信息。
 * 全部取不到时回落主键，仍可与用户点击的行对应。</p>
 *
 * <p>不标识记录的「确认删除该记录？」在长表格中要求用户凭记忆核对点击的是哪一行，
 * 而删除不可逆。超长值截断，否则一条回调地址即可把气泡撑至半屏宽。</p>
 */
function recordLabel<T extends object>(record: T, columns: CrudColumn<T>[], rowKey: string): string {
  for (const column of columns) {
    if (column.render) {
      continue;
    }
    const value = valueOf(record, column.dataIndex);
    const text = typeof value === 'string' ? value.trim() : typeof value === 'number' ? String(value) : '';
    if (text) {
      return text.length > 40 ? `${text.slice(0, 40)}…` : text;
    }
  }
  return String(idOf(record, rowKey));
}

function idOf<T>(record: T | undefined, rowKey: string): unknown {
  return record == null ? '' : (record as FormValues)[rowKey];
}

function actionKey<T>(record: T, rowKey: string, action: string): string {
  return `${String(idOf(record, rowKey))}:${action}`;
}

/** 空值判定：undefined / null / 空串都算没填。0 与 false 是有效取值，不能一起判空。 */
function blank(value: unknown): boolean {
  return value === undefined || value === null || value === '';
}

/**
 * 筛选标签上显示的值。
 *
 * <p>枚举筛选要显示中文选项名而不是后端码：标签上写「status = SUSPENDED」等于把翻译工作
 * 退回给管理员，而同一份 options 里本来就有「已挂起」。实体筛选（自定义控件）拿不到名字，
 * 原样显示 id —— 编一个名字比显示 id 更糟。</p>
 */
function chipText(value: unknown, options?: CrudFieldOption[]): string {
  const matched = options?.find((option) => option.value === value);
  const text = matched ? matched.label : String(value);
  return text.length > 24 ? `${text.slice(0, 24)}…` : text;
}

/**
 * 将已清空的筛选项归一为 undefined，不向后端发送空串。
 *
 * allowClear 清空输入框后 draft 中保留 {@code ''}，直接发送即产生 {@code ?code=}。
 * 数值与枚举参数会被 Spring 判为类型不匹配，返回的 400 携带英文原始异常。
 *
 * 键须保留而非删除：{@code setQuery} 为浅合并，删除键表示「该项不变」，
 * 已生效的旧值会持续留在 query 中，导致筛选无法清除。axios 会跳过 undefined 参数。
 */
function prune(values: FormValues): FormValues {
  const next: FormValues = {};
  Object.entries(values).forEach(([key, value]) => {
    next[key] = value === '' ? undefined : value;
  });
  return next;
}
