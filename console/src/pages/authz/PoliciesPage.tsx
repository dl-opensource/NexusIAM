import { useCallback, useEffect, useRef, useState } from 'react';
import type { ChangeEvent, KeyboardEvent as ReactKeyboardEvent } from 'react';
import {
  Alert,
  Button,
  Col,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Radio,
  Row,
  Select,
  Space,
  Switch,
  Tag,
  Tooltip,
  type TableColumnsType,
} from 'antd';
import { del, get, post, put, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { ConfirmAction, Hint, JsonBlock, KeyValue, SectionPanel, StatusTag, TagList, ToneTag, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastError, toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

const API = '/api/v1/policies';

type DefinitionMode = 'DSL' | 'JSON';

/** 后端 PolicyVO */
interface PolicyRow {
  id: number;
  tenantId?: number;
  code?: string;
  name?: string;
  description?: string | null;
  model?: string;
  definitionType?: string;
  definition?: string | null;
  definitionJson?: Record<string, unknown> | null;
  resourceScope?: string | null;
  actionScope?: string | null;
  priority?: number | null;
  effectOnMatch?: string | null;
  stepUpFactors?: string[] | null;
  enabled?: boolean;
  dryRun?: boolean;
  currentVersion?: number | null;
  systemBuiltin?: boolean;
  riskThreshold?: number | null;
  riskAction?: string | null;
  compileStatus?: string | null;
  compileError?: string | null;
  createdAt?: string;
  updatedAt?: string;
  createdBy?: string | null;
  updatedBy?: string | null;
}

interface PolicyQuery {
  keyword?: string;
  model?: string;
  definitionType?: string;
  effectOnMatch?: string;
  enabled?: boolean;
}

/** 后端 DslGrammarVO */
interface DslGrammar {
  version?: string;
  grammar?: string;
  keywords?: string[];
  operators?: string[];
  effects?: string[];
  functions?: string[];
  namespaces?: Record<string, string[]>;
  conditionOps?: string[];
  examples?: string[];
}

/** 后端 PolicyValidateResult.ErrorItem，convert 复用同一结构 */
interface CheckIssue {
  line: number;
  column: number;
  message?: string;
  severity?: string;
}

interface ValidateResult {
  valid: boolean;
  errors?: CheckIssue[];
  warnings?: CheckIssue[];
  normalizedDsl?: string | null;
  conditionCount?: number;
}

interface ConvertResult {
  success: boolean;
  dsl?: string | null;
  json?: Record<string, unknown> | null;
  errors?: CheckIssue[];
  direction?: string;
}

/**
 * 后端 PolicyVersionVO。
 *
 * definition / definitionJson / diff 三个字段只有单版本接口会回，版本列表刻意不带 ——
 * 一个版本的正文加 diff 能有几十 KB，上百个版本一次性拖回来只会让面板卡住，
 * 而列表上只显示版本号、变更说明、修改人和时间。要看内容点「查看」。
 */
interface PolicyVersion {
  id?: number;
  policyId?: number;
  policyCode?: string;
  version?: number;
  definition?: string | null;
  definitionJson?: Record<string, unknown> | null;
  changeSummary?: string | null;
  diff?: string | null;
  current?: boolean;
  published?: boolean;
  createdAt?: string;
  createdBy?: string | null;
}

/** 后端 PolicyDiffVO */
interface PolicyDiff {
  fromVersion?: number;
  toVersion?: number;
  diff?: string | null;
  added?: number;
  removed?: number;
  changed?: boolean;
  summary?: string[];
}

/** 后端 EvaluationTrace */
interface EvaluationTrace {
  policyId?: number;
  policyCode?: string;
  policyName?: string;
  version?: number;
  priority?: number;
  effect?: string;
  model?: string;
  dryRun?: boolean;
  outcome?: string;
  detail?: string;
  steps?: number;
  micros?: number;
}

/** 后端 PolicySimulateResult */
interface SimulateResult {
  effect?: string;
  allowed?: boolean;
  stepUpFactors?: string[];
  matchedPolicyId?: number;
  matchedPolicyCode?: string;
  matchedPolicyVersion?: number;
  reason?: string;
  evaluationPath?: string[];
  traces?: EvaluationTrace[];
  candidateCount?: number;
  matchedCount?: number;
  riskScore?: number;
  durationMs?: number;
  variables?: Record<string, unknown> | null;
}

interface PolicyExportBundle {
  formatVersion?: string;
  exportedAt?: string;
  source?: string;
  tenantId?: number;
  count?: number;
  policies?: { code?: string; name?: string }[];
}

interface PolicyImportResult {
  total?: number;
  created?: number;
  updated?: number;
  skipped?: number;
  failures?: string[];
  codes?: string[];
}

interface SimulateTarget {
  /** 只评估该编码的策略；留空评估全部启用策略 */
  policyCode?: string;
  title?: string;
  /** 编辑器里尚未保存的正文，对应 simulate 的 draftDefinition */
  draft?: { definition: string; definitionType: DefinitionMode };
}

interface EditorTarget {
  mode: 'create' | 'edit';
  record?: PolicyRow;
  /** 从语法示例载入时的初始正文 */
  initialDefinition?: string;
}

const MODEL_OPTIONS = ['ACL', 'RBAC', 'ABAC', 'PBAC'].map((value) => ({ label: value, value }));
const EFFECT_OPTIONS = ['ALLOW', 'DENY', 'STEP_UP'].map((value) => ({ label: value, value }));
const TYPE_OPTIONS = [
  { label: 'DSL', value: 'DSL' },
  { label: '结构化 JSON', value: 'JSON' },
];
const SUBJECT_TYPE_OPTIONS = ['USER', 'SERVICE_ACCOUNT', 'AGENT', 'GROUP', 'ORG'].map((value) => ({
  label: value,
  value,
}));
const ENABLED_OPTIONS = [
  { label: '已启用', value: true },
  { label: '已停用', value: false },
];

/** effect 的三/四种取值里 STEP_UP 与 INDETERMINATE 不在 StatusTag 内置映射中 */
const EFFECT_MAP = {
  STEP_UP: { text: '升级认证', color: 'warning' },
  INDETERMINATE: { text: '不确定', color: 'warning' },
};

const OUTCOME_MAP = {
  APPLIED: { text: '已生效', color: 'success' },
  SHADOW_ONLY: { text: '仅影子', color: 'warning' },
  OVERRIDDEN: { text: '被覆盖', color: 'default' },
  SCOPE_MISMATCH: { text: '范围不匹配', color: 'default' },
  CONDITION_MISMATCH: { text: '条件不满足', color: 'default' },
  COMPILE_ERROR: { text: '编译错误', color: 'error' },
  EVAL_ERROR: { text: '求值错误', color: 'error' },
  STEP_LIMIT: { text: '步数超限', color: 'warning' },
};

const COMPILE_MAP = {
  OK: { text: '编译通过', color: 'success' },
  ERROR: { text: '编译失败', color: 'error' },
};

/** 导出接口返回的是 JSON 信封而不是文件流，这里在浏览器侧自己落盘。 */
function saveJsonFile(data: unknown, fileName: string) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = fileName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function stamp(): string {
  const now = new Date();
  const pad = (value: number) => (value < 10 ? `0${value}` : String(value));
  return `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
}

/**
 * 策略即代码：列表、DSL/JSON 双形态编辑器、语法校验与互转、版本对比与回滚、决策模拟、影子模式、导入导出。
 *
 * <p>本页不使用 CrudPage —— 策略正文有校验/转换/版本/试跑四条独立链路，声明式配置表达不了。</p>
 */
export default function PoliciesPage() {
  const { hasPermission, isPlatformAdmin } = useSession();
  const canWrite = hasPermission('policy:write');
  const canDelete = hasPermission('policy:delete');
  const canPublish = hasPermission('policy:publish');
  const canSimulate = hasPermission('authz:simulate');

  /**
   * 平台级策略（tenant_id=0）对所有租户可见（后端 PolicyQuery.includePlatform 默认 true），
   * 但只有平台管理员能改：requireEntity(id, true) 会按归属租户校验。
   * 平台管理员的会话仍绑定在其归属租户上，所以判据看身份而不是租户上下文。
   */
  const writable = (record: PolicyRow) => record.tenantId !== 0 || isPlatformAdmin;

  const [filters, setFilters] = useState<PolicyQuery>({});
  const [selected, setSelected] = useState<number[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [editor, setEditor] = useState<EditorTarget | null>(null);
  const [versionsOf, setVersionsOf] = useState<PolicyRow | null>(null);
  const [simulateTarget, setSimulateTarget] = useState<SimulateTarget | null>(null);
  const [grammarOpen, setGrammarOpen] = useState(false);
  const [engineOpen, setEngineOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);

  const [grammar, setGrammar] = useState<DslGrammar | null>(null);
  const [schema, setSchema] = useState<Record<string, unknown> | null>(null);
  const [metaLoading, setMetaLoading] = useState(false);

  const loadMeta = useCallback(async () => {
    setMetaLoading(true);
    try {
      const [grammarVo, schemaDoc] = await Promise.all([
        get<DslGrammar>(`${API}/dsl-grammar`),
        get<Record<string, unknown>>(`${API}/json-schema`),
      ]);
      setGrammar(grammarVo ?? null);
      setSchema(schemaDoc ?? null);
    } catch {
      // 拦截器已提示；帮助面板会显示重试入口
    } finally {
      setMetaLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadMeta();
  }, [loadMeta]);

  const table = usePagedTable<PolicyRow, PolicyQuery>(
    (query) => get<PageResult<PolicyRow>>(API, query),
    { pageSize: 20 },
  );

  const runRow = async (key: string, action: () => Promise<unknown>) => {
    setBusy(key);
    try {
      await action();
      await table.reload();
    } catch {
      // 拦截器已提示
    } finally {
      setBusy(null);
    }
  };

  const exportPolicies = async () => {
    setBusy('export');
    try {
      let bundle: PolicyExportBundle;
      if (selected.length > 0) {
        const query = selected.map((id) => `ids=${id}`).join('&');
        bundle = await post<PolicyExportBundle>(`${API}/export?${query}`);
      } else {
        bundle = await post<PolicyExportBundle>(`${API}/export`, filters);
      }
      saveJsonFile(bundle, `nexusiam-policies-${stamp()}.json`);
      toastSuccess(`已导出 ${bundle?.count ?? bundle?.policies?.length ?? 0} 条策略`);
    } catch {
      // 拦截器已提示
    } finally {
      setBusy(null);
    }
  };

  const columns: TableColumnsType<PolicyRow> = [
    {
      title: '策略名称',
      dataIndex: 'name',
      width: 200,
      render: (value: unknown, record) => (
        <div style={{ minWidth: 0 }}>
          <div>{value == null || value === '' ? <span className="nx-faint">-</span> : String(value)}</div>
          {record.dryRun ? <Tag style={{ marginTop: 2 }}>影子模式</Tag> : null}
          {record.tenantId === 0 ? <Hint>平台级 · 对所有租户生效</Hint> : null}
        </div>
      ),
    },
    {
      title: '编码',
      dataIndex: 'code',
      width: 200,
      render: (value: unknown) => <span className="nx-mono">{value == null ? '-' : String(value)}</span>,
    },
    { title: '模型', dataIndex: 'model', width: 80 },
    { title: '定义', dataIndex: 'definitionType', width: 80 },
    { title: '优先级', dataIndex: 'priority', width: 80 },
    {
      title: '效果',
      dataIndex: 'effectOnMatch',
      width: 100,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={EFFECT_MAP} />,
    },
    {
      title: '状态',
      dataIndex: 'enabled',
      width: 90,
      render: (value: unknown) => <StatusTag value={value ? 'ENABLED' : 'DISABLED'} />,
    },
    {
      title: '版本',
      dataIndex: 'currentVersion',
      width: 70,
      render: (value: unknown) => <span className="nx-mono">v{value == null ? 0 : String(value)}</span>,
    },
    {
      title: '编译',
      dataIndex: 'compileStatus',
      width: 100,
      render: (value: unknown, record) =>
        record.compileError ? (
          <Tooltip title={record.compileError}>
            <span>
              <StatusTag value={value == null ? null : String(value)} map={COMPILE_MAP} />
            </span>
          </Tooltip>
        ) : (
          <StatusTag value={value == null ? null : String(value)} map={COMPILE_MAP} />
        ),
    },
    {
      title: '更新时间',
      dataIndex: 'updatedAt',
      width: 170,
      render: (value: unknown) => (
        <span style={{ whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>
          {value == null || value === '' ? <span className="nx-faint">-</span> : formatTime(String(value))}
        </span>
      ),
    },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 340,
      render: (_: unknown, record) => (
        <Space size={2} wrap>
          {canWrite && writable(record) ? (
            <Button type="link" size="small" onClick={() => setEditor({ mode: 'edit', record })}>
              编辑
            </Button>
          ) : null}
          {canSimulate ? (
            <Button
              type="link"
              size="small"
              onClick={() => setSimulateTarget({ policyCode: record.code, title: record.name })}
            >
              模拟
            </Button>
          ) : null}
          <Button type="link" size="small" onClick={() => setVersionsOf(record)}>
            版本
          </Button>
          {canPublish && writable(record) ? (
            record.enabled ? (
              <ConfirmAction
                title={`停用策略 ${record.code}？`}
                description="停用后该策略立即退出决策，已生效的授权不会被回收。"
                onConfirm={() => runRow(`${record.id}:disable`, () => post(`${API}/${record.id}/disable`))}
              >
                停用
              </ConfirmAction>
            ) : (
              <Button
                type="link"
                size="small"
                loading={busy === `${record.id}:enable`}
                onClick={() => void runRow(`${record.id}:enable`, () => post(`${API}/${record.id}/enable`))}
              >
                启用
              </Button>
            )
          ) : null}
          {canPublish && writable(record) ? (
            <ConfirmAction
              danger={false}
              title={record.dryRun ? `关闭 ${record.code} 的影子模式？` : `把 ${record.code} 切到影子模式？`}
              description="影子模式下策略只记录命中链，不参与最终决策，用于上线前观察影响面。"
              okText="切换"
              onConfirm={() =>
                runRow(`${record.id}:dry-run`, () => post(`${API}/${record.id}/dry-run?enabled=${!record.dryRun}`))
              }
            >
              {record.dryRun ? '关闭影子' : '影子模式'}
            </ConfirmAction>
          ) : null}
          {canDelete && !record.systemBuiltin && writable(record) ? (
            <ConfirmAction
              title={`删除策略 ${record.code}？`}
              description="删除后不可恢复；如需保留记录请改为停用。"
              onConfirm={async () => {
                try {
                  await del(`${API}/${record.id}`);
                  toastSuccess('已删除');
                  await table.reload();
                } catch {
                  // 拦截器已提示；ConfirmAction 不吞异常，此处须捕获异常
                }
              }}
            >
              删除
            </ConfirmAction>
          ) : null}
        </Space>
      ),
    },
  ];

  return (
    <PageContainer
      title="授权策略"
      description="策略即代码：DSL 与结构化 JSON 双形态编辑、语法校验、版本回滚与决策模拟"
      extra={
        <>
          <Button onClick={() => setGrammarOpen(true)}>DSL 语法</Button>
          <Button onClick={() => setEngineOpen(true)}>引擎信息</Button>
        </>
      }
    >
      <Toolbar>
        <Input.Search
          allowClear
          placeholder="编码 / 名称 / 说明 / 正文"
          style={{ width: 240 }}
          value={filters.keyword ?? ''}
          onChange={(event) => setFilters({ ...filters, keyword: event.target.value })}
          onSearch={() => table.setQuery(filters)}
        />
        <Select
          allowClear
          placeholder="状态"
          style={{ width: 110 }}
          options={ENABLED_OPTIONS}
          value={filters.enabled}
          onChange={(value: boolean | undefined) => setFilters({ ...filters, enabled: value })}
        />
        <Select
          allowClear
          placeholder="授权模型"
          style={{ width: 120 }}
          options={MODEL_OPTIONS}
          value={filters.model}
          onChange={(value: string | undefined) => setFilters({ ...filters, model: value })}
        />
        <Select
          allowClear
          placeholder="命中效果"
          style={{ width: 130 }}
          options={EFFECT_OPTIONS}
          value={filters.effectOnMatch}
          onChange={(value: string | undefined) => setFilters({ ...filters, effectOnMatch: value })}
        />
        <Select
          allowClear
          placeholder="定义形态"
          style={{ width: 130 }}
          options={TYPE_OPTIONS}
          value={filters.definitionType}
          onChange={(value: string | undefined) => setFilters({ ...filters, definitionType: value })}
        />
        <Button onClick={() => table.setQuery(filters)}>查询</Button>
        <Button
          onClick={() => {
            setFilters({});
            table.resetQuery({});
          }}
        >
          重置
        </Button>
        <div className="nx-toolbar-spacer" />
        {canWrite ? <Button onClick={() => setImportOpen(true)}>导入</Button> : null}
        <Button loading={busy === 'export'} onClick={() => void exportPolicies()}>
          {selected.length > 0 ? `导出选中（${selected.length}）` : '导出'}
        </Button>
        {canWrite ? (
          <Button type="primary" onClick={() => setEditor({ mode: 'create' })}>
            新建策略
          </Button>
        ) : null}
      </Toolbar>

      <DataTable<PolicyRow>
        source={{
          records: table.records,
          loading: table.loading,
          pagination: table.pagination,
          error: table.error,
          onRetry: table.reload,
        }}
        columns={columns}
        rowSelection={{
          selectedRowKeys: selected,
          onChange: (keys) => setSelected(keys.map((key) => Number(key))),
          preserveSelectedRowKeys: true,
        }}
      />

      <PolicyVersionsDrawer
        policy={versionsOf}
        canRollback={hasPermission('policy:rollback') && versionsOf != null && writable(versionsOf)}
        onClose={() => setVersionsOf(null)}
        onChanged={() => void table.reload()}
      />

      <PolicyEditorDrawer
        target={editor}
        grammar={grammar}
        schema={schema}
        metaLoading={metaLoading}
        onReloadMeta={() => void loadMeta()}
        canSimulate={canSimulate}
        onClose={() => setEditor(null)}
        onSaved={() => void table.reload()}
        onSimulate={(target) => setSimulateTarget(target)}
      />

      <PolicySimulateDrawer target={simulateTarget} onClose={() => setSimulateTarget(null)} />

      <Modal
        title="Policy DSL 语法说明"
        open={grammarOpen}
        onCancel={() => setGrammarOpen(false)}
        footer={<Button onClick={() => setGrammarOpen(false)}>关闭</Button>}
        width={920}
        destroyOnHidden
      >
        <GrammarHelp
          grammar={grammar}
          loading={metaLoading}
          onReload={() => void loadMeta()}
          onUseExample={(example) => {
            setGrammarOpen(false);
            setEditor({ mode: 'create', initialDefinition: example });
          }}
        />
      </Modal>

      <Modal title="策略引擎运行态" open={engineOpen} onCancel={() => setEngineOpen(false)} footer={null} width={760} destroyOnHidden>
        {engineOpen ? <EngineBody /> : null}
      </Modal>

      <Modal
        title="导入策略包"
        open={importOpen}
        onCancel={() => setImportOpen(false)}
        footer={null}
        width={760}
        destroyOnHidden
      >
        {importOpen && canWrite ? <ImportBody onClose={() => setImportOpen(false)} onDone={() => void table.reload()} /> : null}
      </Modal>
    </PageContainer>
  );
}

// ============================== 编辑器 ==============================

/** antd Form 的 initialValues 要求可索引对象，这里必须用 type 而不是 interface（interface 拿不到隐式索引签名） */
type EditorFormValues = {
  code: string;
  name: string;
  description?: string;
  model?: string;
  priority?: number;
  effectOnMatch?: string;
  stepUpFactors?: string[];
  enabled?: boolean;
  dryRun?: boolean;
  resourceScope?: string;
  actionScope?: string;
  changeSummary?: string;
};

interface CheckState {
  title: string;
  ok: boolean;
  issues: CheckIssue[];
  warnings: CheckIssue[];
  normalizedDsl?: string | null;
  conditionCount?: number;
}

function PolicyEditorDrawer({
  target,
  grammar,
  schema,
  metaLoading,
  onReloadMeta,
  canSimulate,
  onClose,
  onSaved,
  onSimulate,
}: {
  target: EditorTarget | null;
  grammar: DslGrammar | null;
  schema: Record<string, unknown> | null;
  metaLoading: boolean;
  onReloadMeta: () => void;
  canSimulate: boolean;
  onClose: () => void;
  onSaved: () => void;
  onSimulate: (target: SimulateTarget) => void;
}) {
  return (
    <Drawer
      title={target?.mode === 'edit' ? `编辑策略 ${target.record?.code ?? ''}` : '新建策略'}
      size={1180}
      open={target !== null}
      onClose={onClose}
      destroyOnHidden
      mask={{ closable: false }}
    >
      {target ? (
        <EditorBody
          key={`${target.mode}:${target.record?.id ?? 'new'}`}
          target={target}
          grammar={grammar}
          schema={schema}
          metaLoading={metaLoading}
          onReloadMeta={onReloadMeta}
          canSimulate={canSimulate}
          onClose={onClose}
          onSaved={onSaved}
          onSimulate={onSimulate}
        />
      ) : null}
    </Drawer>
  );
}

function EditorBody({
  target,
  grammar,
  schema,
  metaLoading,
  onReloadMeta,
  canSimulate,
  onClose,
  onSaved,
  onSimulate,
}: {
  target: EditorTarget;
  grammar: DslGrammar | null;
  schema: Record<string, unknown> | null;
  metaLoading: boolean;
  onReloadMeta: () => void;
  canSimulate: boolean;
  onClose: () => void;
  onSaved: () => void;
  onSimulate: (target: SimulateTarget) => void;
}) {
  const record = target.record;
  const [form] = Form.useForm<EditorFormValues>();
  const [mode, setMode] = useState<DefinitionMode>(record?.definitionType === 'JSON' ? 'JSON' : 'DSL');
  const [text, setText] = useState<string>(() => initialText(target));
  const [check, setCheck] = useState<CheckState | null>(null);
  const [checking, setChecking] = useState(false);
  const [converting, setConverting] = useState(false);
  const [saving, setSaving] = useState(false);

  const initialValues: EditorFormValues = {
    code: record?.code ?? '',
    name: record?.name ?? '',
    description: record?.description ?? undefined,
    model: record?.model ?? 'PBAC',
    priority: record?.priority ?? undefined,
    effectOnMatch: record?.effectOnMatch ?? undefined,
    stepUpFactors: record?.stepUpFactors ?? [],
    enabled: record?.enabled ?? true,
    dryRun: record?.dryRun ?? false,
    resourceScope: record?.resourceScope ?? undefined,
    actionScope: record?.actionScope ?? undefined,
    changeSummary: '',
  };

  const validate = async () => {
    if (text.trim() === '') {
      toastError(mode === 'DSL' ? '请先填写 DSL 策略正文' : '请先填写结构化 JSON');
      return;
    }
    setChecking(true);
    try {
      const result = await post<ValidateResult>(`${API}/validate`, { definition: text, definitionType: mode });
      setCheck({
        title: mode === 'DSL' ? 'DSL 语法校验' : '结构化 JSON 校验',
        ok: result?.valid ?? false,
        issues: result?.errors ?? [],
        warnings: result?.warnings ?? [],
        normalizedDsl: result?.normalizedDsl ?? null,
        conditionCount: result?.conditionCount ?? 0,
      });
    } catch {
      // 拦截器已提示
    } finally {
      setChecking(false);
    }
  };

  const convert = async () => {
    if (text.trim() === '') {
      toastError('没有可转换的内容');
      return;
    }
    setConverting(true);
    try {
      const result = await post<ConvertResult>(`${API}/convert`, { definition: text, definitionType: mode });
      if (!result?.success) {
        setCheck({ title: '转换失败', ok: false, issues: result?.errors ?? [], warnings: [] });
        return;
      }
      if (mode === 'DSL') {
        setMode('JSON');
        setText(JSON.stringify(result.json ?? {}, null, 2));
        toastSuccess('已转换为结构化 JSON');
      } else {
        setMode('DSL');
        setText(result.dsl ?? '');
        toastSuccess('已转换为 DSL');
      }
      setCheck(null);
    } catch {
      // 拦截器已提示
    } finally {
      setConverting(false);
    }
  };

  const save = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    if (text.trim() === '') {
      toastError(mode === 'DSL' ? '请填写 DSL 策略正文' : '请填写结构化 JSON');
      return;
    }
    let definitionJson: Record<string, unknown> | undefined;
    if (mode === 'JSON') {
      try {
        definitionJson = JSON.parse(text) as Record<string, unknown>;
      } catch {
        toastError('结构化定义不是合法 JSON，请先修正');
        return;
      }
    }
    const body = {
      code: values.code?.trim(),
      name: values.name?.trim(),
      description: values.description,
      model: values.model,
      definitionType: mode,
      definition: mode === 'DSL' ? text : undefined,
      definitionJson,
      resourceScope: values.resourceScope,
      actionScope: values.actionScope,
      priority: values.priority,
      effectOnMatch: values.effectOnMatch,
      stepUpFactors: values.stepUpFactors,
      enabled: values.enabled,
      dryRun: values.dryRun,
      changeSummary: values.changeSummary,
    };
    setSaving(true);
    try {
      if (target.mode === 'create') {
        await post<PolicyRow>(API, body);
        toastSuccess('策略已创建');
      } else {
        await put<PolicyRow>(`${API}/${record?.id}`, body);
        toastSuccess('策略已保存，版本号 +1');
      }
      onSaved();
      onClose();
    } catch {
      // 后端语法校验失败时会返回 POLICY_PARSE_ERROR，拦截器已提示，保留正文让用户改
    } finally {
      setSaving(false);
    }
  };

  /** TextArea 默认把 Tab 当焦点跳转，策略正文缩进很常用，这里拦下来插入两个空格。 */
  const onDefinitionKeyDown = (event: ReactKeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key !== 'Tab') {
      return;
    }
    event.preventDefault();
    const area = event.currentTarget;
    const start = area.selectionStart;
    const end = area.selectionEnd;
    setText(`${text.slice(0, start)}  ${text.slice(end)}`);
    // 受控组件重渲染后光标会落到末尾，等这一帧提交完再复位
    requestAnimationFrame(() => {
      area.selectionStart = start + 2;
      area.selectionEnd = start + 2;
    });
  };

  return (
    <>
      <Form form={form} layout="vertical" initialValues={initialValues}>
        <Row gutter={16}>
          <Col span={8}>
            <Form.Item
              name="code"
              label="策略编码"
              tooltip="租户内唯一，授权决策日志与试跑都按编码引用"
              rules={[{ required: true, message: '请填写策略编码' }]}
            >
              <Input className="nx-mono" placeholder="POLICY_PROD_DB_DENY" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="name" label="策略名称" rules={[{ required: true, message: '请填写策略名称' }]}>
              <Input placeholder="生产数据库访问" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="model" label="授权模型" tooltip="留空时后端按条件引用的命名空间自动推断">
              <Select allowClear options={MODEL_OPTIONS} placeholder="PBAC" />
            </Form.Item>
          </Col>
          <Col span={16}>
            <Form.Item name="description" label="策略说明">
              <Input placeholder="这条策略的用途" />
            </Form.Item>
          </Col>
          <Col span={4}>
            <Form.Item name="priority" label="优先级" tooltip="数字越小越先求值；留空则取正文里的 priority">
              <InputNumber style={{ width: '100%' }} placeholder="100" />
            </Form.Item>
          </Col>
          <Col span={4}>
            <Form.Item name="effectOnMatch" label="命中效果" tooltip="留空则取正文里的 effect">
              <Select allowClear options={EFFECT_OPTIONS} placeholder="DENY" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="stepUpFactors" label="STEP_UP 因子" tooltip="仅 effect=STEP_UP 时使用，回车分隔">
              <Select mode="tags" tokenSeparators={[',', ' ']} placeholder="MFA / PASSKEY" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="resourceScope" label="资源范围" tooltip="逗号分隔，支持 * 与 ?；留空则从正文提取">
              <Input className="nx-mono" placeholder="db:prod:*,app:finance:*" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="actionScope" label="动作范围" tooltip="逗号分隔；留空则从正文提取">
              <Input className="nx-mono" placeholder="read,write,delete" />
            </Form.Item>
          </Col>
          <Col span={4}>
            <Form.Item name="enabled" label="启用" valuePropName="checked">
              <Switch />
            </Form.Item>
          </Col>
          <Col span={4}>
            <Form.Item name="dryRun" label="影子模式" valuePropName="checked" tooltip="只记录命中链，不参与最终决策">
              <Switch />
            </Form.Item>
          </Col>
          <Col span={16}>
            <Form.Item name="changeSummary" label="本次变更说明" tooltip="写入版本快照，版本历史里可见">
              <Input placeholder={target.mode === 'edit' ? '例如：收紧非工作时间的写操作' : '初始版本'} />
            </Form.Item>
          </Col>
        </Row>
      </Form>

      <Row gutter={16}>
        <Col span={14}>
          <SectionPanel
            title={
              <Space size={8}>
                <span>策略正文</span>
                <Radio.Group
                  size="small"
                  optionType="button"
                  options={TYPE_OPTIONS}
                  value={mode}
                  onChange={(event) => {
                    const next = event.target.value as DefinitionMode;
                    setMode(next);
                    setCheck(null);
                  }}
                />
              </Space>
            }
            description={
              mode === 'DSL'
                ? '当前是 DSL 文本形态，保存时 definitionType=DSL'
                : '当前是结构化 JSON 形态，保存时 definitionType=JSON 并以 definitionJson 为准'
            }
            extra={
              <>
                <Button size="small" loading={checking} onClick={() => void validate()}>
                  校验
                </Button>
                <Button size="small" loading={converting} onClick={() => void convert()}>
                  {mode === 'DSL' ? '转为 JSON' : '转为 DSL'}
                </Button>
                {canSimulate ? (
                  <Button
                    size="small"
                    onClick={() => {
                      if (text.trim() === '') {
                        toastError('请先填写策略正文');
                        return;
                      }
                      onSimulate({
                        policyCode: form.getFieldValue('code') as string | undefined,
                        title: '未保存的草稿',
                        draft: { definition: text, definitionType: mode },
                      });
                    }}
                  >
                    试跑草稿
                  </Button>
                ) : null}
              </>
            }
          >
            <Input.TextArea
              className="nx-mono"
              value={text}
              onChange={(event) => setText(event.target.value)}
              onKeyDown={onDefinitionKeyDown}
              autoSize={{ minRows: 18, maxRows: 34 }}
              spellCheck={false}
              style={{ lineHeight: 1.75, tabSize: 2 }}
              placeholder={
                mode === 'DSL'
                  ? 'policy "生产库写操作限制" {\n  effect = DENY\n  priority = 10\n  resource = "db:prod:*"\n  action in ["write", "delete"]\n  when {\n    not (subject.roles contains "dba")\n  }\n}'
                  : '{\n  "effect": "DENY",\n  "priority": 10,\n  "target": { "resources": ["db:prod:*"], "actions": ["write"] },\n  "condition": { "left": "subject.roles", "op": "CONTAINS", "right": "dba", "negate": true }\n}'
              }
            />
            {check ? (
              <div style={{ marginTop: 12 }}>
                <CheckPanel check={check} definition={text} onUseNormalized={setText} />
              </div>
            ) : null}
          </SectionPanel>
        </Col>
        <Col span={10}>
          {mode === 'DSL' ? (
            <GrammarHelp grammar={grammar} loading={metaLoading} onReload={onReloadMeta} onUseExample={setText} />
          ) : (
            <SectionPanel title="结构化策略 JSON Schema" description="来自 GET /api/v1/policies/json-schema">
              {schema ? <JsonBlock value={schema} maxHeight={620} /> : <Hint>Schema 尚未加载</Hint>}
            </SectionPanel>
          )}
        </Col>
      </Row>

      <div style={{ marginTop: 16, display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
        <Button onClick={onClose}>取消</Button>
        <Button type="primary" loading={saving} onClick={() => void save()}>
          保存
        </Button>
      </div>
    </>
  );
}

function initialText(target: EditorTarget): string {
  if (target.mode === 'create') {
    return target.initialDefinition ?? '';
  }
  const record = target.record;
  if (!record) {
    return '';
  }
  if (record.definitionType === 'JSON') {
    return record.definitionJson ? JSON.stringify(record.definitionJson, null, 2) : record.definition ?? '';
  }
  return record.definition ?? '';
}

function CheckPanel({
  check,
  definition,
  onUseNormalized,
}: {
  check: CheckState;
  definition: string;
  onUseNormalized: (text: string) => void;
}) {
  const lines = definition.split('\n');
  if (check.ok) {
    return (
      <>
        <Alert
          type="success"
          showIcon
          title={`${check.title}通过，解析出 ${check.conditionCount ?? 0} 个 when 条件`}
          action={
            check.normalizedDsl && check.normalizedDsl !== definition ? (
              <Button size="small" onClick={() => onUseNormalized(check.normalizedDsl ?? '')}>
                用规范化文本替换
              </Button>
            ) : null
          }
        />
        {check.warnings.length > 0 ? <IssueList title="警告" issues={check.warnings} lines={lines} /> : null}
      </>
    );
  }
  return (
    <>
      <Alert type="error" showIcon title={`${check.title}未通过，共 ${check.issues.length} 处错误`} />
      <IssueList title="错误" issues={check.issues} lines={lines} />
      {check.warnings.length > 0 ? <IssueList title="警告" issues={check.warnings} lines={lines} /> : null}
    </>
  );
}

/** 校验错误带行列号，把对应源码行一并列出来，管理员不用自己数行。 */
function IssueList({ title, issues, lines }: { title: string; issues: CheckIssue[]; lines: string[] }) {
  if (issues.length === 0) {
    return null;
  }
  return (
    <div style={{ marginTop: 10 }}>
      <Hint>{title}</Hint>
      <ol style={{ margin: '6px 0 0', paddingInlineStart: 20 }}>
        {issues.map((issue, index) => (
          <li key={index} style={{ marginBottom: 6 }}>
            <span className="nx-mono">
              第 {issue.line} 行第 {issue.column} 列
            </span>
            <span style={{ marginLeft: 8 }}>{issue.message}</span>
            {issue.line >= 1 && issue.line <= lines.length ? (
              <div
                className="nx-mono"
                style={{ marginTop: 2, padding: '2px 6px', background: 'var(--nx-fill)', border: 'var(--nx-line-width, 1px) solid var(--nx-line)', fontSize: 12 }}
              >
                {lines[issue.line - 1] || '（空行）'}
              </div>
            ) : null}
          </li>
        ))}
      </ol>
    </div>
  );
}

// ============================== 语法帮助 ==============================

function GrammarHelp({
  grammar,
  loading,
  onReload,
  onUseExample,
}: {
  grammar: DslGrammar | null;
  loading: boolean;
  onReload: () => void;
  onUseExample: (example: string) => void;
}) {
  if (loading && !grammar) {
    return (
      <SectionPanel title="DSL 语法说明">
        <Hint>正在从后端加载语法说明…</Hint>
      </SectionPanel>
    );
  }
  if (!grammar) {
    return (
      <SectionPanel title="DSL 语法说明">
        <Alert type="warning" showIcon title="语法说明加载失败" description="编辑器仍可正常使用，只是没有语法参考。" />
        <div style={{ marginTop: 8 }}>
          <Button size="small" onClick={onReload}>
            重试
          </Button>
        </div>
      </SectionPanel>
    );
  }
  return (
    <>
      <SectionPanel title={`Policy DSL 语法 v${grammar.version ?? '-'}`} description="来自 GET /api/v1/policies/dsl-grammar">
        <JsonBlock value={grammar.grammar ?? ''} maxHeight={340} />
      </SectionPanel>
      <SectionPanel title="关键字与运算符">
        <KeyValue
          columns={1}
          items={[
            { label: '关键字', value: <TagList values={grammar.keywords} /> },
            { label: '运算符', value: <TagList values={grammar.operators} /> },
            { label: 'effect', value: <TagList values={grammar.effects} /> },
            { label: '内置函数', value: <TagList values={grammar.functions} /> },
            { label: '结构化条件运算符', value: <TagList values={grammar.conditionOps} /> },
          ]}
        />
      </SectionPanel>
      <SectionPanel title="变量命名空间">
        <KeyValue
          columns={1}
          items={Object.entries(grammar.namespaces ?? {}).map(([namespace, attributes]) => ({
            label: `${namespace}.*`,
            value: attributes.length === 0 ? <Hint>整体作为变量使用</Hint> : <TagList values={attributes} />,
          }))}
        />
      </SectionPanel>
      <SectionPanel title="示例策略">
        {(grammar.examples ?? []).map((example, index) => (
          <div key={index} style={{ marginBottom: 12 }}>
            <Button size="small" type="link" style={{ paddingInline: 0 }} onClick={() => onUseExample(example)}>
              载入编辑器
            </Button>
            <JsonBlock value={example} maxHeight={180} />
          </div>
        ))}
      </SectionPanel>
    </>
  );
}

// ============================== 版本历史 ==============================

function PolicyVersionsDrawer({
  policy,
  canRollback,
  onClose,
  onChanged,
}: {
  policy: PolicyRow | null;
  canRollback: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  return (
    <Drawer
      title={`版本历史 ${policy?.code ?? ''}`}
      size={980}
      open={policy !== null}
      onClose={onClose}
      destroyOnHidden
    >
      {policy ? (
        <VersionsBody key={policy.id} policy={policy} canRollback={canRollback} onChanged={onChanged} />
      ) : null}
    </Drawer>
  );
}

function VersionsBody({
  policy,
  canRollback,
  onChanged,
}: {
  policy: PolicyRow;
  canRollback: boolean;
  onChanged: () => void;
}) {
  const [versions, setVersions] = useState<PolicyVersion[]>([]);
  const [loading, setLoading] = useState(false);
  const [from, setFrom] = useState<number | undefined>(undefined);
  const [to, setTo] = useState<number | undefined>(undefined);
  const [diff, setDiff] = useState<PolicyDiff | null>(null);
  const [diffLoading, setDiffLoading] = useState(false);
  const [viewing, setViewing] = useState<PolicyVersion | null>(null);
  const [loadingVersion, setLoadingVersion] = useState<number | null>(null);

  const loadDiff = useCallback(
    async (fromVersion?: number, toVersion?: number) => {
      if (fromVersion == null || toVersion == null) {
        return;
      }
      setDiffLoading(true);
      try {
        const result = await get<PolicyDiff>(`${API}/${policy.id}/diff`, { from: fromVersion, to: toVersion });
        setDiff(result ?? null);
      } catch {
        // 拦截器已提示
      } finally {
        setDiffLoading(false);
      }
    },
    [policy.id],
  );

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const list = await get<PolicyVersion[]>(`${API}/${policy.id}/versions`);
      const records = list ?? [];
      setVersions(records);
      // 默认对比「当前版本 vs 上一版本」，这是回滚前最常看的一组
      const latest = records[0]?.version;
      const previous = records[1]?.version ?? records[0]?.version;
      setTo(latest);
      setFrom(previous);
      if (latest != null && previous != null && latest !== previous) {
        await loadDiff(previous, latest);
      } else {
        setDiff(null);
      }
    } catch {
      // 拦截器已提示
    } finally {
      setLoading(false);
    }
  }, [policy.id, loadDiff]);

  useEffect(() => {
    void load();
  }, [load]);

  const viewVersion = async (version?: number) => {
    if (version == null) {
      return;
    }
    setLoadingVersion(version);
    try {
      const detail = await get<PolicyVersion>(`${API}/${policy.id}/versions/${version}`);
      setViewing(detail ?? null);
    } catch {
      // 拦截器已提示
    } finally {
      setLoadingVersion(null);
    }
  };

  const rollback = async (version?: number) => {
    if (version == null) {
      return;
    }
    try {
      await post(`${API}/${policy.id}/rollback?version=${version}`);
      toastSuccess(`已回滚到 v${version}，并生成新版本`);
      await load();
      onChanged();
    } catch {
      // 拦截器已提示；ConfirmAction 不吞异常，此处须捕获异常
    }
  };

  const versionOptions = versions.map((item) => ({ label: `v${item.version ?? 0}`, value: item.version ?? 0 }));

  const columns: TableColumnsType<PolicyVersion> = [
    {
      title: '版本',
      dataIndex: 'version',
      width: 90,
      render: (value: unknown, record) => (
        <Space size={4}>
          <span className="nx-mono">v{String(value ?? 0)}</span>
          {record.current ? <ToneTag tone="success">当前</ToneTag> : null}
        </Space>
      ),
    },
    { title: '变更说明', dataIndex: 'changeSummary', width: 280 },
    { title: '修改人', dataIndex: 'createdBy', width: 120 },
    {
      title: '修改时间',
      dataIndex: 'createdAt',
      width: 170,
      render: (value: unknown) => (
        <span style={{ whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>
          {value == null || value === '' ? <span className="nx-faint">-</span> : formatTime(String(value))}
        </span>
      ),
    },
    {
      title: '操作',
      key: '__actions',
      width: 200,
      render: (_: unknown, record) => (
        <Space size={2} wrap>
          <Button
            type="link"
            size="small"
            loading={loadingVersion === record.version}
            onClick={() => void viewVersion(record.version)}
          >
            查看
          </Button>
          <Button
            type="link"
            size="small"
            onClick={() => {
              setFrom(record.version);
              setTo(versions[0]?.version);
              void loadDiff(record.version, versions[0]?.version);
            }}
          >
            对比至今
          </Button>
          {canRollback && !record.current ? (
            <ConfirmAction
              title={`回滚到 v${record.version}？`}
              description="回滚会立即生效并生成一个新版本，历史记录不可修改。"
              okText="回滚"
              onConfirm={() => rollback(record.version)}
            >
              回滚
            </ConfirmAction>
          ) : null}
        </Space>
      ),
    },
  ];

  return (
    <>
      <Toolbar>
        <Hint>对比</Hint>
        <Select
          style={{ width: 110 }}
          options={versionOptions}
          value={from}
          placeholder="左侧版本"
          onChange={(value: number | undefined) => setFrom(value)}
        />
        <span className="nx-faint">→</span>
        <Select
          style={{ width: 110 }}
          options={versionOptions}
          value={to}
          placeholder="右侧版本"
          onChange={(value: number | undefined) => setTo(value)}
        />
        <Button loading={diffLoading} onClick={() => void loadDiff(from, to)}>
          查看差异
        </Button>
        <div className="nx-toolbar-spacer" />
        <Button onClick={() => void load()}>刷新</Button>
      </Toolbar>

      {/* 历史版本没有上限，老策略攒几百条很常见；一页 20 条，只有一页时不显示分页器 */}
      <DataTable<PolicyVersion>
        source={{ records: versions, loading, pagination: { pageSize: 20, hideOnSinglePage: true } }}
        columns={columns}
      />

      <div style={{ marginTop: 16 }}>
        <DiffView diff={diff} loading={diffLoading} />
      </div>

      <Modal
        title={viewing ? `v${viewing.version} 正文` : '版本正文'}
        open={viewing !== null}
        onCancel={() => setViewing(null)}
        footer={<Button onClick={() => setViewing(null)}>关闭</Button>}
        width={860}
        destroyOnHidden
      >
        {viewing ? (
          <>
            <KeyValue
              columns={2}
              items={[
                { label: '策略编码', value: viewing.policyCode },
                { label: '修改人', value: viewing.createdBy },
                { label: '修改时间', value: viewing.createdAt ? formatTime(viewing.createdAt) : undefined },
                { label: '已发布', value: viewing.published ? '是' : '否' },
                { label: '变更说明', value: viewing.changeSummary },
              ]}
            />
            <div style={{ marginTop: 16 }}>
              <Hint>DSL 正文</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={viewing.definition ?? ''} maxHeight={320} />
              </div>
            </div>
            {viewing.definitionJson ? (
              <div style={{ marginTop: 16 }}>
                <Hint>结构化定义</Hint>
                <div style={{ marginTop: 6 }}>
                  <JsonBlock value={viewing.definitionJson} maxHeight={260} />
                </div>
              </div>
            ) : null}
          </>
        ) : null}
      </Modal>
    </>
  );
}

function DiffView({ diff, loading }: { diff: PolicyDiff | null; loading: boolean }) {
  return (
    <SectionPanel
      title={
        diff
          ? `v${diff.fromVersion ?? 0} → v${diff.toVersion ?? 0} 差异（+${diff.added ?? 0} / -${diff.removed ?? 0}）`
          : '版本差异'
      }
      description={loading ? '正在计算差异…' : undefined}
    >
      {!diff ? (
        <Hint>选择两个版本后查看差异</Hint>
      ) : !diff.changed ? (
        <Hint>两个版本内容完全一致</Hint>
      ) : (
        <>
          {(diff.summary ?? []).length > 0 ? (
            <ul style={{ margin: '0 0 10px', paddingInlineStart: 20 }}>
              {(diff.summary ?? []).map((item, index) => (
                <li key={index}>{item}</li>
              ))}
            </ul>
          ) : null}
          <div
            className="nx-mono"
            style={{ border: 'var(--nx-line-width, 1px) solid var(--nx-line)', maxHeight: 360, overflow: 'auto', fontSize: 12, lineHeight: 1.7 }}
          >
            {(diff.diff ?? '').split('\n').map((line, index) => (
              <div
                key={index}
                style={{
                  padding: '0 8px',
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-all',
                  // 增删色走 CSS 变量：写死浅色值的话，暗色基调下浅底配浅字会读不出内容
                  background: line.startsWith('- ')
                    ? 'var(--nx-danger-bg)'
                    : line.startsWith('+ ')
                      ? 'var(--nx-success-bg)'
                      : undefined,
                  color: line.startsWith('- ')
                    ? 'var(--nx-danger)'
                    : line.startsWith('+ ')
                      ? 'var(--nx-success)'
                      : 'var(--nx-text)',
                }}
              >
                {line === '' ? '\u00a0' : line}
              </div>
            ))}
          </div>
        </>
      )}
    </SectionPanel>
  );
}

// ============================== 模拟器 ==============================

type SimulateFormValues = {
  username?: string;
  subjectType?: string;
  resource: string;
  action?: string;
  roles?: string[];
  ip?: string;
  riskScore?: number;
  resourceSensitivity?: string;
  policyCode?: string;
  subjectAttributes?: string;
  resourceAttributes?: string;
  environment?: string;
  includeDryRun?: boolean;
  includeVariables?: boolean;
};

/**
 * 模拟器抽屉。
 *
 * <p>zIndex 抬高一档：它可以由编辑器抽屉里的「试跑草稿」叠开，而两个 Drawer 默认同层级，
 * 谁在上面只取决于 portal 挂载的先后顺序 —— 用户先开过模拟器再开编辑器时就会被盖住。</p>
 */
function PolicySimulateDrawer({ target, onClose }: { target: SimulateTarget | null; onClose: () => void }) {
  return (
    <Drawer
      title={target?.draft ? '策略试跑（未保存草稿）' : `策略模拟 ${target?.title ?? target?.policyCode ?? ''}`}
      size={940}
      zIndex={1010}
      open={target !== null}
      onClose={onClose}
      destroyOnHidden
    >
      {target ? <SimulateBody key={JSON.stringify(target)} target={target} /> : null}
    </Drawer>
  );
}

function SimulateBody({ target }: { target: SimulateTarget }) {
  const [form] = Form.useForm<SimulateFormValues>();
  const [result, setResult] = useState<SimulateResult | null>(null);
  const [running, setRunning] = useState(false);

  const initialValues: SimulateFormValues = {
    subjectType: 'USER',
    resource: '',
    policyCode: target.policyCode,
    includeDryRun: true,
    includeVariables: false,
  };

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    const attributes = parseJsonFields(values);
    if (attributes == null) {
      return;
    }
    const body = {
      username: values.username,
      subjectType: values.subjectType,
      resource: values.resource,
      action: values.action,
      roles: values.roles,
      ip: values.ip,
      riskScore: values.riskScore,
      resourceSensitivity: values.resourceSensitivity,
      policyCode: values.policyCode,
      subjectAttributes: attributes.subject,
      resourceAttributes: attributes.resource,
      environment: attributes.environment,
      includeDryRun: values.includeDryRun,
      includeVariables: values.includeVariables,
      draftDefinition: target.draft?.definition,
      draftDefinitionType: target.draft?.definitionType,
    };
    setRunning(true);
    try {
      const simulated = await post<SimulateResult>(`${API}/simulate`, body);
      setResult(simulated ?? null);
    } catch {
      // 草稿正文解析失败时后端返回 POLICY_PARSE_ERROR，拦截器已提示
    } finally {
      setRunning(false);
    }
  };

  return (
    <>
      <Form form={form} layout="vertical" initialValues={initialValues}>
        <Row gutter={16}>
          <Col span={8}>
            <Form.Item name="subjectType" label="主体类型">
              <Select options={SUBJECT_TYPE_OPTIONS} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item
              name="username"
              label="主体 ID / 用户名"
              tooltip="同时作为 subjectId 与 subject.username；填纯数字 ID 时引擎会去目录补齐角色、用户组与权限"
            >
              <Input placeholder="zhangsan 或 10086" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item
              name="roles"
              label="主体角色"
              tooltip="写入 subject.roles；留空且主体 ID 是数字时由引擎自动补齐"
            >
              <Select mode="tags" tokenSeparators={[',', ' ']} placeholder="dba / developer" />
            </Form.Item>
          </Col>
          <Col span={12}>
            <Form.Item name="resource" label="资源" rules={[{ required: true, message: '请填写资源标识' }]}>
              <Input className="nx-mono" placeholder="db:prod:orders" />
            </Form.Item>
          </Col>
          <Col span={6}>
            <Form.Item name="action" label="动作" tooltip="留空按 * 处理">
              <Input className="nx-mono" placeholder="write" />
            </Form.Item>
          </Col>
          <Col span={6}>
            <Form.Item name="resourceSensitivity" label="资源敏感度" tooltip="写入 resource.sensitivity">
              <Input placeholder="HIGH" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="ip" label="来源 IP" tooltip="写入 environment.ip，DSL 里可用 in cidr 判定">
              <Input className="nx-mono" placeholder="10.1.2.3" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="riskScore" label="风险评分" tooltip="0-100，参与 riskThreshold 降级判定">
              <InputNumber style={{ width: '100%' }} min={0} max={100} placeholder="35" />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="policyCode" label="只评估该策略编码" tooltip="留空则评估全部启用策略">
              <Input className="nx-mono" allowClear placeholder={target.draft ? '草稿编码' : '留空 = 全部'} />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="subjectAttributes" label="附加主体属性（JSON）">
              <Input.TextArea className="nx-mono" rows={3} placeholder='{"department":"研发"}' />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="resourceAttributes" label="附加资源属性（JSON）">
              <Input.TextArea className="nx-mono" rows={3} placeholder='{"owner":"lisi","tags":["prod"]}' />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="environment" label="环境上下文（JSON）">
              <Input.TextArea className="nx-mono" rows={3} placeholder='{"geo":"CN","hour":22,"deviceCompliant":false}' />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="includeDryRun" label="把影子策略也算进来" valuePropName="checked">
              <Switch />
            </Form.Item>
          </Col>
          <Col span={8}>
            <Form.Item name="includeVariables" label="返回完整变量快照" valuePropName="checked">
              <Switch />
            </Form.Item>
          </Col>
        </Row>
      </Form>

      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 16 }}>
        <Hint>模拟以 dryRun 方式执行，只产出决策与命中链，不写决策日志、不改变任何授权</Hint>
        <div className="nx-toolbar-spacer" />
        <Button type="primary" loading={running} onClick={() => void submit()}>
          开始模拟
        </Button>
      </div>

      {target.draft ? (
        <SectionPanel title="待试跑的草稿正文" description={`形态：${target.draft.definitionType}`}>
          <JsonBlock value={target.draft.definition} maxHeight={200} />
        </SectionPanel>
      ) : null}

      {result ? <SimulateResultView result={result} /> : null}
    </>
  );
}

/** 三个属性框都是可选 JSON，任意一个不合法就整体不提交，避免把半份上下文送去求值。 */
function parseJsonFields(values: SimulateFormValues) {
  const parse = (raw: string | undefined, label: string): Record<string, unknown> | null | undefined => {
    if (raw == null || raw.trim() === '') {
      return undefined;
    }
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (typeof parsed !== 'object' || parsed == null || Array.isArray(parsed)) {
        toastError(`${label}必须是一个 JSON 对象`);
        return null;
      }
      return parsed as Record<string, unknown>;
    } catch {
      toastError(`${label}不是合法 JSON`);
      return null;
    }
  };
  const subject = parse(values.subjectAttributes, '附加主体属性');
  const resource = parse(values.resourceAttributes, '附加资源属性');
  const environment = parse(values.environment, '环境上下文');
  if (subject === null || resource === null || environment === null) {
    return null;
  }
  return { subject, resource, environment };
}

/** 求值轨迹本身没有唯一键，附加序号供 rowKey 使用 */
type TraceRow = EvaluationTrace & { traceKey: number };

function SimulateResultView({ result }: { result: SimulateResult }) {
  const traces: TraceRow[] = (result.traces ?? []).map((trace, index) => ({ ...trace, traceKey: index }));
  const columns: TableColumnsType<TraceRow> = [
    { title: '优先级', dataIndex: 'priority', width: 80 },
    {
      title: '策略',
      dataIndex: 'policyCode',
      width: 220,
      render: (value: unknown, record) => (
        <span className="nx-mono">
          {value == null ? '-' : String(value)}
          <span className="nx-faint"> (v{record.version ?? 0})</span>
        </span>
      ),
    },
    {
      title: '效果',
      dataIndex: 'effect',
      width: 100,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={EFFECT_MAP} />,
    },
    {
      title: '求值结果',
      dataIndex: 'outcome',
      width: 120,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={OUTCOME_MAP} />,
    },
    { title: '说明', dataIndex: 'detail' },
    { title: '步数', dataIndex: 'steps', width: 70 },
  ];

  return (
    <>
      <SectionPanel title="决策结果">
        <Space size={12} align="center" style={{ marginBottom: 12 }}>
          <StatusTag value={result.effect ?? null} map={EFFECT_MAP} />
          <span style={{ fontSize: 13 }}>
            {result.allowed ? '该请求会被放行' : '该请求会被拒绝'}
            <span className="nx-faint">
              {' '}
              · 候选策略 {result.candidateCount ?? 0} 条 · 命中 {result.matchedCount ?? 0} 条 · 耗时 {result.durationMs ?? 0} ms
            </span>
          </span>
        </Space>
        <KeyValue
          columns={2}
          items={[
            { label: '决策理由', value: result.reason },
            {
              label: '命中策略',
              value: result.matchedPolicyCode ? (
                <span className="nx-mono">
                  {result.matchedPolicyCode} (v{result.matchedPolicyVersion ?? 0})
                </span>
              ) : undefined,
            },
            { label: 'STEP_UP 因子', value: <TagList values={result.stepUpFactors} /> },
            { label: '风险分', value: result.riskScore ?? undefined },
          ]}
        />
      </SectionPanel>

      <SectionPanel title="命中链" description="引擎按优先级逐条求值的文本轨迹">
        {(result.evaluationPath ?? []).length === 0 ? (
          <Hint>没有可展示的命中链</Hint>
        ) : (
          <ol style={{ margin: 0, paddingInlineStart: 20 }}>
            {(result.evaluationPath ?? []).map((line, index) => (
              <li key={index} className="nx-mono" style={{ marginBottom: 4, fontSize: 12, wordBreak: 'break-all' }}>
                {line}
              </li>
            ))}
          </ol>
        )}
      </SectionPanel>

      <SectionPanel title="策略求值轨迹">
        <DataTable<TraceRow>
          source={{ records: traces, loading: false, pagination: false }}
          rowKey="traceKey"
          columns={columns}
        />
      </SectionPanel>

      {result.variables ? (
        <SectionPanel title="变量快照" description="求值时解析到的全部属性，用于排查属性缺失">
          <JsonBlock value={result.variables} maxHeight={300} />
        </SectionPanel>
      ) : null}
    </>
  );
}

// ============================== 引擎信息 / 导入 ==============================

function EngineBody() {
  const [info, setInfo] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await get<Record<string, unknown>>(`${API}/engine`);
      setInfo(data ?? null);
    } catch {
      // 拦截器已提示
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  if (loading && !info) {
    return <Hint>正在读取引擎运行态…</Hint>;
  }
  if (!info) {
    return (
      <>
        <Alert type="warning" showIcon title="引擎信息读取失败" />
        <div style={{ marginTop: 8 }}>
          <Button size="small" onClick={() => void load()}>
            重试
          </Button>
        </div>
      </>
    );
  }

  const entries = Object.entries(info);
  const scalars = entries.filter(([, value]) => typeof value !== 'object' || value === null);
  const objects = entries.filter(([, value]) => typeof value === 'object' && value !== null);

  return (
    <>
      <KeyValue
        columns={2}
        items={scalars.map(([key, value]) => ({
          label: key,
          value: typeof value === 'boolean' ? (value ? '是' : '否') : String(value ?? '-'),
        }))}
      />
      {objects.map(([key, value]) => (
        <div key={key} style={{ marginTop: 16 }}>
          <Hint>{key}</Hint>
          <div style={{ marginTop: 6 }}>
            <JsonBlock value={value} maxHeight={200} />
          </div>
        </div>
      ))}
    </>
  );
}

function ImportBody({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [bundle, setBundle] = useState<PolicyExportBundle | null>(null);
  const [parseError, setParseError] = useState<string | null>(null);
  const [overwrite, setOverwrite] = useState(false);
  const [importing, setImporting] = useState(false);
  const [result, setResult] = useState<PolicyImportResult | null>(null);

  const pick = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    // 清空 value，否则连续两次选同一个文件不会触发 change
    event.target.value = '';
    if (!file) {
      return;
    }
    setFileName(file.name);
    setResult(null);
    try {
      const parsed = JSON.parse(await file.text()) as PolicyExportBundle;
      if (!parsed || !Array.isArray(parsed.policies) || parsed.policies.length === 0) {
        setBundle(null);
        setParseError('文件里没有 policies 数组，或数组为空');
        return;
      }
      setBundle(parsed);
      setParseError(null);
    } catch {
      setBundle(null);
      setParseError('文件不是合法的 JSON');
    }
  };

  const run = async () => {
    if (!bundle) {
      return;
    }
    setImporting(true);
    try {
      const imported = await post<PolicyImportResult>(`${API}/import?overwrite=${overwrite}`, bundle);
      setResult(imported ?? null);
      toastSuccess(
        `导入完成：新建 ${imported?.created ?? 0} 条，覆盖 ${imported?.updated ?? 0} 条，跳过 ${imported?.skipped ?? 0} 条`,
      );
      onDone();
    } catch {
      // 拦截器已提示
    } finally {
      setImporting(false);
    }
  };

  return (
    <>
      <input ref={inputRef} type="file" accept=".json,application/json" style={{ display: 'none' }} onChange={(event) => void pick(event)} />
      <Space size={8} wrap>
        <Button onClick={() => inputRef.current?.click()}>选择策略包（.json）</Button>
        {fileName ? <span className="nx-mono">{fileName}</span> : <Hint>导出得到的 JSON 可直接回导</Hint>}
      </Space>

      {parseError ? (
        <div style={{ marginTop: 12 }}>
          <Alert type="error" showIcon title={parseError} />
        </div>
      ) : null}

      {bundle ? (
        <div style={{ marginTop: 16 }}>
          <KeyValue
            columns={2}
            items={[
              { label: '包格式版本', value: bundle.formatVersion },
              { label: '来源实例', value: bundle.source },
              { label: '导出时间', value: bundle.exportedAt ? formatTime(bundle.exportedAt) : undefined },
              { label: '策略条数', value: bundle.count ?? bundle.policies?.length ?? 0 },
            ]}
          />
          <div style={{ marginTop: 12 }}>
            <Hint>包内策略编码</Hint>
            <div style={{ marginTop: 6 }}>
              <TagList values={(bundle.policies ?? []).map((item) => item.code ?? '-')} />
            </div>
          </div>
        </div>
      ) : null}

      <div style={{ marginTop: 16 }}>
        <Space size={8}>
          <Switch checked={overwrite} onChange={setOverwrite} />
          <span>覆盖同编码的已有策略</span>
          <Hint>关闭时已存在的编码会被跳过</Hint>
        </Space>
      </div>

      {result ? (
        <div style={{ marginTop: 16 }}>
          <KeyValue
            columns={2}
            items={[
              { label: '包内总数', value: result.total ?? 0 },
              { label: '新建', value: result.created ?? 0 },
              { label: '覆盖更新', value: result.updated ?? 0 },
              { label: '跳过', value: result.skipped ?? 0 },
            ]}
          />
          {(result.failures ?? []).length > 0 ? (
            <div style={{ marginTop: 12 }}>
              <Alert
                type="warning"
                showIcon
                title={`${(result.failures ?? []).length} 条导入失败`}
                description={
                  <ul style={{ margin: 0, paddingInlineStart: 18 }}>
                    {(result.failures ?? []).map((item, index) => (
                      <li key={index}>{item}</li>
                    ))}
                  </ul>
                }
              />
            </div>
          ) : null}
        </div>
      ) : null}

      <div style={{ marginTop: 20, display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
        <Button onClick={onClose}>关闭</Button>
        <Button type="primary" disabled={!bundle} loading={importing} onClick={() => void run()}>
          开始导入
        </Button>
      </div>
    </>
  );
}
