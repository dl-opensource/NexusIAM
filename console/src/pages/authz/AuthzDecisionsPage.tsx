import { useState, type ReactNode } from 'react';
import {
  Button,
  DatePicker,
  Drawer,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Typography,
  type TableColumnsType,
} from 'antd';
import dayjs, { type Dayjs } from 'dayjs';
import { ReloadOutlined } from '@ant-design/icons';
import { get, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { Hint, JsonBlock, KeyValue, SectionPanel, StatusTag, ToneTag, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { formatTime } from '@/utils/format';

/** com.nexusiam.policy.dto.DecisionLogVO —— 列表与详情用的是同一个读取模型，没有单独的详情端点。 */
interface DecisionLog {
  id: number;
  tenantId?: number;
  /** 请求 / 链路 ID，可与审计日志按 traceId 对齐 */
  requestId?: string;
  subjectType?: string;
  subjectId?: string;
  subjectName?: string;
  resource?: string;
  action?: string;
  /** 决策时的环境属性快照：ip / geo / deviceCompliant / riskScore 等 */
  environment?: Record<string, unknown> | null;
  /** ALLOW / DENY / STEP_UP / INDETERMINATE */
  decision?: string;
  /** 附加义务，STEP_UP 时为 REQUIRE_MFA 之类 */
  obligation?: string;
  matchedPolicyId?: number;
  matchedPolicyCode?: string;
  matchedVersion?: number;
  /** 决策理由，回答「为什么被拒」的第一手依据 */
  reason?: string;
  /** 命中链，评估过程中依次命中的规则 */
  evaluationPath?: string[];
  riskScore?: number;
  durationMs?: number;
  /** GATEWAY / SDK / API / CONSOLE */
  pepSource?: string;
  createdAt?: string;
}

/** com.nexusiam.policy.dto.DecisionLogQuery（继承 PageQuery，keyword 对 resource/subjectId/subjectName/reason/requestId 做模糊或匹配）。 */
interface DecisionLogQuery {
  keyword?: string;
  subjectType?: string;
  subjectId?: string;
  subjectName?: string;
  resource?: string;
  action?: string;
  decision?: string;
  matchedPolicyCode?: string;
  pepSource?: string;
  minRiskScore?: number;
  from?: string;
  to?: string;
}

/** 筛选表单的值：时间是 Dayjs、数字控件可能给 null，提交前统一转成 DecisionLogQuery。 */
interface FilterFormValues {
  range?: [Dayjs | null, Dayjs | null] | null;
  decision?: string;
  keyword?: string;
  subjectType?: string;
  subjectId?: string;
  subjectName?: string;
  resource?: string;
  action?: string;
  matchedPolicyCode?: string;
  pepSource?: string;
  minRiskScore?: number | null;
}

/** DecisionLogQuery.from/to 是无时区的 LocalDateTime，与全站其它时间参数一样发 ISO 串。 */
const ISO_LOCAL = 'YYYY-MM-DDTHH:mm:ss';

/** 被拒的行铺淡红底：这一页最主要的用途就是排查拒绝，被拒的记录必须在长表格里自己跳出来。
 * 取 CSS 变量而不是写死 #fff1f0，否则暗色基调下浅底配浅字会读不出内容。 */
const DENY_ROW_BG = 'var(--nx-danger-bg)';

const DECISION_OPTIONS = [
  { label: 'ALLOW（允许）', value: 'ALLOW' },
  { label: 'DENY（拒绝）', value: 'DENY' },
  { label: 'STEP_UP（要求升级认证）', value: 'STEP_UP' },
  { label: 'INDETERMINATE（不确定）', value: 'INDETERMINATE' },
];

/** ALLOW 绿、DENY 红已在 StatusTag 内置映射里，这里只补另外两种。取值与 PoliciesPage 保持一致。 */
const EFFECT_MAP = {
  STEP_UP: { text: '升级认证', color: 'warning' },
  INDETERMINATE: { text: '不确定', color: 'warning' },
};

/** 主体类型取自 AuthzDecisionRequest 的枚举；UNKNOWN 是引擎在主体类型缺失时写入的兜底值。 */
const SUBJECT_TYPE_TEXT: Record<string, string> = {
  USER: '用户',
  SERVICE_ACCOUNT: '服务账号',
  AGENT: '智能体',
  GROUP: '用户组',
  UNKNOWN: '未知',
};

const SUBJECT_TYPE_OPTIONS = ['USER', 'SERVICE_ACCOUNT', 'AGENT', 'GROUP'].map((value) => ({
  label: `${SUBJECT_TYPE_TEXT[value]}（${value}）`,
  value,
}));

const PEP_SOURCE_OPTIONS = [
  { label: '网关（GATEWAY）', value: 'GATEWAY' },
  { label: 'SDK', value: 'SDK' },
  { label: '管理 API（API）', value: 'API' },
  { label: '控制台（CONSOLE）', value: 'CONSOLE' },
];

/**
 * 授权决策日志（PDP 留痕）检索台。
 *
 * 只读：POST /decision 与 /decision/batch 是给网关和 SDK 调的决策入口，控制台侧的决策模拟
 * 归「授权策略」页的 simulate/dry-run，这里只回答「刚才那次真实判定为什么是这个结果」。
 * 不用 CrudPage 是因为筛选维度里有时间范围与风险分下限，超出它 filters 的 input/select 能力。
 */
export default function AuthzDecisionsPage() {
  const [form] = Form.useForm<FilterFormValues>();
  const [detail, setDetail] = useState<DecisionLog | null>(null);

  const table = usePagedTable<DecisionLog, DecisionLogQuery>(
    (query) => get<PageResult<DecisionLog>>('/api/v1/authz/decisions', query),
    { pageSize: 20 },
  );

  // presets 的值必须标注成元组，否则会被推断成 Dayjs[] 而通不过 antd 的类型
  const rangePresets: { label: string; value: [Dayjs, Dayjs] }[] = [
    { label: '最近 1 小时', value: [dayjs().subtract(1, 'hour'), dayjs()] },
    { label: '最近 24 小时', value: [dayjs().subtract(24, 'hour'), dayjs()] },
    { label: '最近 7 天', value: [dayjs().subtract(7, 'day'), dayjs()] },
    { label: '最近 30 天', value: [dayjs().subtract(30, 'day'), dayjs()] },
  ];

  /** 用 resetQuery 而不是 setQuery：清空的筛选项必须从 query 里真正消失，否则会一直带在后续请求上。 */
  const search = (values: FilterFormValues) => {
    table.resetQuery(toWire(values));
  };

  const columns: TableColumnsType<DecisionLog> = [
    {
      title: '时间',
      dataIndex: 'createdAt',
      width: 170,
      render: (value: unknown) => (
        <span style={{ whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>
          {value == null || value === '' ? <span className="nx-faint">-</span> : formatTime(String(value))}
        </span>
      ),
    },
    {
      title: '决策结果',
      dataIndex: 'decision',
      width: 110,
      render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={EFFECT_MAP} />,
    },
    {
      title: '主体',
      dataIndex: 'subjectName',
      width: 210,
      render: (_: unknown, record) => (
        <Space size={6}>
          <span>{record.subjectName || record.subjectId || '-'}</span>
          {record.subjectType ? <Hint>{SUBJECT_TYPE_TEXT[record.subjectType] ?? record.subjectType}</Hint> : null}
        </Space>
      ),
    },
    { title: '资源', dataIndex: 'resource', width: 240, ellipsis: true, render: mono },
    { title: '动作', dataIndex: 'action', width: 110, render: mono },
    {
      title: '命中策略',
      dataIndex: 'matchedPolicyCode',
      width: 220,
      render: (_: unknown, record) =>
        record.matchedPolicyCode ? (
          <Space size={6}>
            <span className="nx-mono">{record.matchedPolicyCode}</span>
            {record.matchedVersion != null ? <Hint>v{record.matchedVersion}</Hint> : null}
          </Space>
        ) : (
          <span className="nx-faint">-</span>
        ),
    },
    { title: 'PEP 来源', dataIndex: 'pepSource', width: 110, render: mono },
    {
      title: '耗时(ms)',
      dataIndex: 'durationMs',
      width: 100,
      render: (value: unknown) => (
        <span style={{ fontVariantNumeric: 'tabular-nums' }}>
          {value == null ? <span className="nx-faint">-</span> : String(value)}
        </span>
      ),
    },
    {
      title: '理由',
      dataIndex: 'reason',
      width: 280,
      ellipsis: true,
      // 返回字符串而不是元素，antd 的 ellipsis 才会把它挂成 title 供悬停查看
      render: (value: unknown) => (value == null || value === '' ? <span className="nx-faint">-</span> : String(value)),
    },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 80,
      render: (_: unknown, record) => (
        <Button
          type="link"
          size="small"
          onClick={(event) => {
            event.stopPropagation();
            setDetail(record);
          }}
        >
          详情
        </Button>
      ),
    },
  ];

  return (
    <PageContainer
      title="授权决策日志"
      description="策略决策点（PDP）判定日志"
    >
      <SectionPanel title="检索条件" description="各条件之间是「且」的关系；留空表示不限。">
        <Form form={form} layout="inline" onFinish={search}>
          <Toolbar style={{ marginBottom: 0 }}>
            <Form.Item name="range" label="时间范围" tooltip="按决策落库时间过滤，起止可以只填一边">
              <DatePicker.RangePicker
                showTime
                format="YYYY-MM-DD HH:mm:ss"
                allowEmpty={[true, true]}
                presets={rangePresets}
              />
            </Form.Item>
            <Form.Item name="decision" label="决策结果">
              <Select
                allowClear
                showSearch
                optionFilterProp="label"
                style={{ width: 210 }}
                placeholder="全部结果"
                options={DECISION_OPTIONS}
              />
            </Form.Item>
            <Form.Item name="keyword" label="关键字" tooltip="模糊匹配资源、主体 ID、主体名称、决策理由与请求 ID">
              <Input allowClear style={{ width: 220 }} placeholder="如 db:prod:orders" />
            </Form.Item>
            <Form.Item name="subjectType" label="主体类型">
              <Select
                allowClear
                showSearch
                optionFilterProp="label"
                style={{ width: 200 }}
                placeholder="全部类型"
                options={SUBJECT_TYPE_OPTIONS}
              />
            </Form.Item>
            <Form.Item
              name="subjectId"
              label="主体 ID"
              tooltip="精确匹配"
            >
              <Input allowClear style={{ width: 180 }} placeholder="如 1001；未识别主体填 -" />
            </Form.Item>
            <Form.Item name="subjectName" label="主体名称" tooltip="模糊匹配">
              <Input allowClear style={{ width: 180 }} placeholder="如 zhangsan" />
            </Form.Item>
            <Form.Item name="resource" label="资源" tooltip="模糊匹配">
              <Input allowClear style={{ width: 220 }} placeholder="如 db:prod:orders" />
            </Form.Item>
            <Form.Item name="action" label="动作" tooltip="精确匹配；引擎把留空的动作记为 *">
              <Input allowClear style={{ width: 160 }} placeholder="如 write / read / *" />
            </Form.Item>
            <Form.Item name="pepSource" label="PEP 来源">
              <Select
                allowClear
                showSearch
                optionFilterProp="label"
                style={{ width: 190 }}
                placeholder="全部来源"
                options={PEP_SOURCE_OPTIONS}
              />
            </Form.Item>
            <Form.Item name="matchedPolicyCode" label="命中策略编码" tooltip="精确匹配策略编码">
              <Input allowClear style={{ width: 220 }} placeholder="如 DENY_PROD_DB_WRITE" />
            </Form.Item>
            <Form.Item name="minRiskScore" label="最低风险分" tooltip="只看风险分大于等于该值的决策，0-100">
              <InputNumber style={{ width: 120 }} min={0} max={100} controls={false} placeholder="如 60" />
            </Form.Item>
            <Form.Item>
              <Space>
                <Button type="primary" htmlType="submit">
                  查询
                </Button>
                <Button
                  onClick={() => {
                    form.resetFields();
                    table.resetQuery({});
                  }}
                >
                  重置
                </Button>
              </Space>
            </Form.Item>
          </Toolbar>
        </Form>
      </SectionPanel>

      <SectionPanel title="检索结果" description="被拒绝的记录以浅红底标出。">
        <Toolbar>
          <Hint>命中 {table.total} 条 · 点击任意一行查看完整决策链路</Hint>
          <div className="nx-toolbar-spacer" />
          <Button icon={<ReloadOutlined />} onClick={() => void table.reload()}>
            刷新
          </Button>
        </Toolbar>

        <DataTable<DecisionLog>
          source={table}
          rowKey="id"
          columns={columns}
          onRow={(record) => ({
            style: record.decision === 'DENY' ? { cursor: 'pointer', background: DENY_ROW_BG } : { cursor: 'pointer' },
            onClick: () => setDetail(record),
          })}
        />
      </SectionPanel>

      <Drawer
        title={detail ? `决策详情 · ${detail.decision || '-'}` : '决策详情'}
        size={860}
        open={detail !== null}
        onClose={() => setDetail(null)}
        destroyOnHidden
      >
        {detail ? (
          <>
            <SectionPanel title="决策结果" description="PDP 对本次「主体 · 资源 · 动作」三元组给出的最终裁决">
              <KeyValue columns={2} items={decisionItems(detail)} />
            </SectionPanel>

            <SectionPanel
              title={detail.decision === 'DENY' ? '拒绝原因' : '决策理由'}
              description="来自命中策略的 reason，是回答「为什么」的第一手依据"
            >
              <div style={{ fontSize: 13, lineHeight: 1.7, wordBreak: 'break-all' }}>
                {detail.reason || <span className="nx-faint">本条记录没有留下理由</span>}
              </div>
              {detail.obligation ? (
                <div style={{ marginTop: 10 }}>
                  <Space size={6}>
                    <Hint>附加义务</Hint>
                    <ToneTag tone="warning" className="nx-mono">
                      {detail.obligation}
                    </ToneTag>
                  </Space>
                </div>
              ) : null}
            </SectionPanel>

            <SectionPanel title="主体与资源">
              <KeyValue columns={2} items={requestItems(detail)} />
            </SectionPanel>

            <SectionPanel title="命中链" description="评估过程中依次命中的规则，自上而下即求值顺序">
              {(detail.evaluationPath ?? []).length === 0 ? (
                <Hint>本条记录没有留下命中链</Hint>
              ) : (
                <ol style={{ margin: 0, paddingLeft: 20, fontSize: 12, lineHeight: 1.9 }}>
                  {(detail.evaluationPath ?? []).map((step, index) => (
                    <li key={index} className="nx-mono" style={{ wordBreak: 'break-all' }}>
                      {step}
                    </li>
                  ))}
                </ol>
              )}
            </SectionPanel>

            {detail.environment && Object.keys(detail.environment).length > 0 ? (
              <SectionPanel title="环境属性快照" description="决策时刻的 IP / 地理 / 设备合规 / 风险分等上下文">
                <JsonBlock value={detail.environment} maxHeight={300} />
              </SectionPanel>
            ) : null}
          </>
        ) : null}
      </Drawer>
    </PageContainer>
  );
}

function toWire(values: FilterFormValues): DecisionLogQuery {
  return {
    keyword: trimmed(values.keyword),
    decision: trimmed(values.decision),
    subjectType: trimmed(values.subjectType),
    subjectId: trimmed(values.subjectId),
    subjectName: trimmed(values.subjectName),
    resource: trimmed(values.resource),
    action: trimmed(values.action),
    matchedPolicyCode: trimmed(values.matchedPolicyCode),
    pepSource: trimmed(values.pepSource),
    minRiskScore: values.minRiskScore ?? undefined,
    from: values.range?.[0]?.format(ISO_LOCAL),
    to: values.range?.[1]?.format(ISO_LOCAL),
  };
}

function trimmed(value?: string | null): string | undefined {
  return value == null || value.trim() === '' ? undefined : value.trim();
}

function mono(value: unknown): ReactNode {
  return value == null || value === '' ? (
    <span className="nx-faint">-</span>
  ) : (
    <span className="nx-mono">{String(value)}</span>
  );
}

function copyableMono(value?: string | null): ReactNode {
  if (value == null || value === '') {
    return <span className="nx-faint">-</span>;
  }
  return (
    <Typography.Text className="nx-mono" style={{ fontSize: 12 }} copyable={{ text: value }}>
      {value}
    </Typography.Text>
  );
}

function decisionItems(record: DecisionLog): { label: string; value?: ReactNode }[] {
  return [
    { label: '时间', value: formatTime(record.createdAt) },
    { label: '决策结果', value: <StatusTag value={record.decision} map={EFFECT_MAP} /> },
    { label: '命中策略编码', value: mono(record.matchedPolicyCode) },
    { label: '命中策略 ID', value: record.matchedPolicyId },
    { label: '命中策略版本', value: record.matchedVersion },
    { label: '附加义务', value: mono(record.obligation) },
    { label: '风险分', value: record.riskScore },
    { label: '评估耗时', value: record.durationMs == null ? undefined : `${record.durationMs} ms` },
    { label: 'PEP 来源', value: mono(record.pepSource) },
    { label: '请求 / 链路 ID', value: copyableMono(record.requestId) },
    { label: '记录 ID', value: record.id },
    { label: '租户 ID', value: record.tenantId },
  ];
}

function requestItems(record: DecisionLog): { label: string; value?: ReactNode }[] {
  return [
    {
      label: '主体类型',
      value: record.subjectType ? SUBJECT_TYPE_TEXT[record.subjectType] ?? record.subjectType : undefined,
    },
    { label: '主体 ID', value: mono(record.subjectId) },
    { label: '主体名称', value: record.subjectName },
    { label: '动作', value: mono(record.action) },
    { label: '资源', value: mono(record.resource) },
  ];
}
