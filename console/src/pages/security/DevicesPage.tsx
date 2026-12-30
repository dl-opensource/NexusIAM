import { useCallback, useEffect, useLayoutEffect, useState, type ReactNode } from 'react';
import { Alert, Button, Drawer, Form, Input, Modal, Select, Space, Tooltip, type TableColumnsType } from 'antd';
import { ApiError, ErrorCode, del, get, post, put, reasonOf, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { PersonSelect } from '@/components/PersonSelect';
import {
  ConfirmAction,
  Hint,
  JsonBlock,
  KeyValue,
  MetricGrid,
  StatusTag,
  Toolbar,
  type MetricItem,
} from '@/components/ui';
import { useEditorForm } from '@/hooks/useEditorForm';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';
import { jsonRule } from '@/utils/json';

/** com.nexusiam.device.entity.DeviceEntity；trusted / blocked 是 TINYINT，取 0 或 1 */
interface DeviceRow {
  id: number;
  userId?: number | null;
  fingerprint?: string | null;
  deviceName?: string | null;
  browser?: string | null;
  os?: string | null;
  platform?: string | null;
  userAgent?: string | null;
  trusted?: number | null;
  trustedUntil?: string | null;
  blocked?: number | null;
  complianceStatus?: string | null;
  complianceDetail?: string | null;
  firstSeenAt?: string | null;
  lastSeenAt?: string | null;
  lastSeenIp?: string | null;
  seenCount?: number | null;
  createdAt?: string | null;
  updatedAt?: string | null;
}

/** DeviceMapper.countByCompliance 的投影列名就是 k / c */
interface ComplianceStat {
  k?: string | null;
  c?: number | null;
}

interface DeviceFilters {
  keyword?: string;
  userId?: number;
  ip?: string;
  fingerprint?: string;
  complianceStatus?: string;
  trusted?: string;
  blocked?: string;
}

interface ComplianceForm {
  status: string;
  detail?: string;
}

/**
 * 合规统计的加载状态。
 *
 * 分开记录「没权限」与「请求失败」是因为处置方式完全不同：{@code /api/v1/devices/compliance-stats}
 * 与设备列表都经过 {@code DeviceController.requireAdmin()}，持有 device:read 但不是租户管理员的
 * 角色两个请求都会返回 403，此时需找管理员补角色；而网络或后端异常重试即可。
 */
type StatsState = 'loading' | 'ready' | 'denied' | 'error';

const COMPLIANCE_OPTIONS = [
  { label: '合规', value: 'COMPLIANT' },
  { label: '不合规', value: 'NON_COMPLIANT' },
  { label: '未知', value: 'UNKNOWN' },
];

// 后端这两个筛选参数是 Boolean，但 antd Select 的选项值按 string | number 建模，用字符串 'true'/'false' 交给 Spring 转换
const YES_NO = [
  { label: '是', value: 'true' },
  { label: '否', value: 'false' },
];

// STATUS_PRESET 里没有 TRUSTED / BLOCKED / COMPLIANT 这些码，全部走 map 补
const TRUST_MAP = {
  TRUSTED: { text: '可信', color: 'success' },
  UNTRUSTED: { text: '未信任' },
};

const BLOCK_MAP = {
  BLOCKED: { text: '已拉黑', color: 'error' },
  OPEN: { text: '正常', color: 'success' },
};

const COMPLIANCE_MAP = {
  COMPLIANT: { text: '合规', color: 'success' },
  NON_COMPLIANT: { text: '不合规', color: 'error' },
  UNKNOWN: { text: '未知', color: 'warning' },
};

/** 空串会被 axios 原样带上，Spring 把 "" 转 Long / Boolean 会直接 400，发请求前先剔掉 */
function prune(values: object): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== null && value !== '') {
      result[key] = value;
    }
  }
  return result;
}

function prettyJson(raw?: string | null): string {
  if (raw == null || raw.trim() === '') {
    return '';
  }
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export default function DevicesPage() {
  const { hasPermission } = useSession();
  const [form, shouldSyncForm] = useEditorForm<ComplianceForm>();
  const [draft, setDraft] = useState<DeviceFilters>({});
  const [stats, setStats] = useState<ComplianceStat[] | null>(null);
  const [statsState, setStatsState] = useState<StatsState>('loading');
  const [statsError, setStatsError] = useState('');
  const [detail, setDetail] = useState<DeviceRow | null>(null);
  const [editing, setEditing] = useState<DeviceRow | null>(null);
  const [saving, setSaving] = useState(false);

  /**
   * 每次打开弹窗时把表单 store 对齐到本次设备的合规值。
   *
   * <p>不能靠 {@code <Form initialValues>} 传：rc-motion 的 asyncVisible 只有首次打开时是 undefined，
   * 之后每次重开都会把弹窗内容**推迟一个 commit** 再挂载，于是本 effect 跑在 {@code <Form>} 重挂载之前；
   * 而 {@code resetFields()} 按 FormStore 自身的 initialValues 回填，{@code destroyForm} 清 store
   * 却不清 initialValues，该值仍是上一台设备的。紧接着 {@code <Form>} 挂载执行
   * {@code setInitialValues(新值, init=true)}，做的是 {@code merge(新值, store)}，旧 store 会覆盖新值 ——
   * 「改设备 A 的合规状态 → 关闭 → 打开设备 B」看到的还是 A 的值。</p>
   *
   * <p>所以这里让 FormStore 的 initialValues 恒为空对象，值一律用 setFieldsValue 显式写入，
   * 结果与挂载时序无关。关闭时同样跑一遍 resetFields，清掉上次提交失败留下的校验红字。</p>
   *
   * <p>用 useLayoutEffect 而非 useEffect：后者在绘制后才跑，会闪一帧旧数据。</p>
   */
  useLayoutEffect(() => {
    if (!shouldSyncForm(editing != null)) {
      return;
    }
    form.resetFields();
    if (editing) {
      form.setFieldsValue({
        status: editing.complianceStatus ?? 'UNKNOWN',
        detail: prettyJson(editing.complianceDetail),
      });
    }
  }, [editing, form, shouldSyncForm]);

  const canWrite = hasPermission('device:write');
  const canUnset = hasPermission('device:delete');

  const table = usePagedTable<DeviceRow, DeviceFilters>(
    async (query) => get<PageResult<DeviceRow>>('/api/v1/devices', prune(query)),
    { pageSize: 20 },
  );

  const loadStats = useCallback(() => {
    setStatsState('loading');
    get<ComplianceStat[]>('/api/v1/devices/compliance-stats', undefined, { silent: true })
      .then((rows) => {
        setStats(rows ?? []);
        setStatsState('ready');
      })
      .catch((error: unknown) => {
        // 读不到就保持 null：下面的指标会渲染成 —，而不是把「问不到」伪装成「一台都没有」
        setStats(null);
        setStatsError(reasonOf(error));
        const denied = error instanceof ApiError
          && (error.code === ErrorCode.FORBIDDEN || error.status === 403);
        setStatsState(denied ? 'denied' : 'error');
      });
  }, []);

  useEffect(() => {
    loadStats();
  }, [loadStats]);

  const refreshAll = useCallback(async () => {
    loadStats();
    await table.reload();
  }, [loadStats, table]);

  /** stats 为 null 表示这一项根本没读到，必须交给 MetricGrid 渲染成 —，不能退化成 0。 */
  const countOf = (status: string) =>
    stats == null ? null : stats.find((row) => (row.k ?? 'UNKNOWN') === status)?.c ?? 0;

  const nonCompliant = countOf('NON_COMPLIANT');
  const unknown = countOf('UNKNOWN');
  const metrics: MetricItem[] = [
    { label: '合规设备', value: countOf('COMPLIANT') },
    { label: '不合规设备', value: nonCompliant, tone: (nonCompliant ?? 0) > 0 ? 'danger' : undefined },
    { label: '合规状态未知', value: unknown, tone: (unknown ?? 0) > 0 ? 'warning' : undefined },
  ];

  const run = async (action: () => Promise<unknown>, message: string) => {
    try {
      await action();
      toastSuccess(message);
      await refreshAll();
    } catch {
      // axios 拦截器已经弹出错误提示
    }
  };

  const submitCompliance = async () => {
    if (!editing) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    let detailMap: unknown = null;
    if (values.detail != null && values.detail.trim() !== '') {
      try {
        detailMap = JSON.parse(values.detail);
      } catch {
        return;
      }
    }
    setSaving(true);
    try {
      await put(`/api/v1/devices/${editing.id}/compliance`, { status: values.status, detail: detailMap });
      toastSuccess('合规状态已更新');
      setEditing(null);
      await refreshAll();
    } catch {
      // 拦截器已提示，保留表单让用户改完重试
    } finally {
      setSaving(false);
    }
  };

  const columns: TableColumnsType<DeviceRow> = [
    {
      title: '设备',
      dataIndex: 'deviceName',
      render: (_, record) => (
        <div>
          <div>{record.deviceName || record.browser || '未知设备'}</div>
          <Hint>{[record.browser, record.os].filter(Boolean).join(' · ')}</Hint>
        </div>
      ),
    },
    { title: '平台', dataIndex: 'platform', width: 90 },
    {
      title: '指纹',
      dataIndex: 'fingerprint',
      width: 160,
      render: (value: string) =>
        value ? (
          <Tooltip title={value}>
            <span className="nx-mono" style={{ fontSize: 12 }}>
              {value.length > 16 ? `${value.slice(0, 16)}…` : value}
            </span>
          </Tooltip>
        ) : (
          <span className="nx-faint">-</span>
        ),
    },
    {
      title: '最近 IP',
      dataIndex: 'lastSeenIp',
      width: 140,
      render: (value: string) => <span className="nx-mono">{value || '-'}</span>,
    },
    { title: '用户 ID', dataIndex: 'userId', width: 90 },
    {
      title: '可信',
      dataIndex: 'trusted',
      width: 140,
      render: (_, record) => (
        <div>
          <StatusTag value={record.trusted === 1 ? 'TRUSTED' : 'UNTRUSTED'} map={TRUST_MAP} />
          {record.trusted === 1 && record.trustedUntil ? <Hint>至 {formatTime(record.trustedUntil)}</Hint> : null}
        </div>
      ),
    },
    {
      title: '黑名单',
      dataIndex: 'blocked',
      width: 90,
      render: (value: number) => <StatusTag value={value === 1 ? 'BLOCKED' : 'OPEN'} map={BLOCK_MAP} />,
    },
    {
      title: '合规状态',
      dataIndex: 'complianceStatus',
      width: 100,
      render: (value: string) => <StatusTag value={value || 'UNKNOWN'} map={COMPLIANCE_MAP} />,
    },
    { title: '出现次数', dataIndex: 'seenCount', width: 90 },
    { title: '首次发现', dataIndex: 'firstSeenAt', width: 170, render: (value: string) => formatTime(value) },
    { title: '最近活跃', dataIndex: 'lastSeenAt', width: 170, render: (value: string) => formatTime(value) },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 320,
      render: (_, record) => {
        const trusted = record.trusted === 1;
        const blocked = record.blocked === 1;
        // 可信与拉黑都是成对的互斥操作，按当前状态只放其中一个，避免同一行出现自相矛盾的按钮
        const items: ReactNode[] = [
          <Button key="detail" type="link" size="small" onClick={() => setDetail(record)}>
            详情
          </Button>,
        ];
        if (trusted) {
          if (canUnset) {
            items.push(
              <ConfirmAction
                key="untrust"
                title="取消该设备的可信标记？"
                description="取消后该设备重新按未知设备参与风险评分。"
                onConfirm={() => run(() => del(`/api/v1/devices/${record.id}/trust`), '已取消可信标记')}
              >
                取消可信
              </ConfirmAction>,
            );
          }
        } else if (canWrite) {
          items.push(
            <ConfirmAction
              key="trust"
              danger={false}
              title="把该设备标记为可信？"
              description="可信设备在风险评分里会获得减分，请确认它确实归该用户所有。有效期取后端默认天数。"
              onConfirm={() => run(() => post(`/api/v1/devices/${record.id}/trust`), '已标记为可信设备')}
            >
              标记可信
            </ConfirmAction>,
          );
        }
        if (blocked) {
          if (canUnset) {
            items.push(
              <ConfirmAction
                key="unblock"
                danger={false}
                title="解除该设备的拉黑？"
                description="解除后该指纹可以重新建立会话。"
                onConfirm={() => run(() => del(`/api/v1/devices/${record.id}/block`), '已解除拉黑')}
              >
                解除拉黑
              </ConfirmAction>,
            );
          }
        } else if (canWrite) {
          items.push(
            <ConfirmAction
              key="block"
              title="拉黑该设备？"
              description="拉黑后该指纹无法再建立新会话，用户需要换设备登录。"
              onConfirm={() => run(() => post(`/api/v1/devices/${record.id}/block`), '设备已拉黑')}
            >
              拉黑
            </ConfirmAction>,
          );
        }
        if (canWrite) {
          items.push(
            <Button key="compliance" type="link" size="small" onClick={() => setEditing(record)}>
              合规状态
            </Button>,
          );
        }
        return (
          <Space size={2} wrap>
            {items}
          </Space>
        );
      },
    },
  ];

  return (
    <PageContainer
      title="设备"
      description="按指纹归并的登录设备台账，可标记可信、拉黑，或人工纠正合规状态"
    >
      <StatsNotice state={statsState} message={statsError} onRetry={loadStats} />

      <div style={{ marginBottom: 16 }}>
        <MetricGrid items={metrics} />
      </div>

      <Toolbar>
        <Input
          allowClear
          placeholder="设备名 / 浏览器 / 系统 / IP"
          style={{ width: 220 }}
          value={draft.keyword ?? ''}
          onChange={(event) => setDraft({ ...draft, keyword: event.target.value })}
          onPressEnter={() => table.setQuery(draft)}
        />
        <PersonSelect
          style={{ width: 200 }}
          placeholder="选择用户"
          value={draft.userId}
          onChange={(next) => setDraft({ ...draft, userId: next })}
        />
        <Input
          allowClear
          placeholder="最近 IP（精确）"
          style={{ width: 150 }}
          value={draft.ip ?? ''}
          onChange={(event) => setDraft({ ...draft, ip: event.target.value })}
          onPressEnter={() => table.setQuery(draft)}
        />
        <Input
          allowClear
          placeholder="指纹（精确）"
          style={{ width: 150 }}
          value={draft.fingerprint ?? ''}
          onChange={(event) => setDraft({ ...draft, fingerprint: event.target.value })}
          onPressEnter={() => table.setQuery(draft)}
        />
        <Select
          allowClear
          placeholder="合规状态"
          style={{ width: 130 }}
          options={COMPLIANCE_OPTIONS}
          value={draft.complianceStatus}
          onChange={(value) => setDraft({ ...draft, complianceStatus: value })}
        />
        <Select
          allowClear
          placeholder="是否可信"
          style={{ width: 110 }}
          options={YES_NO}
          value={draft.trusted}
          onChange={(value) => setDraft({ ...draft, trusted: value })}
        />
        <Select
          allowClear
          placeholder="是否拉黑"
          style={{ width: 110 }}
          options={YES_NO}
          value={draft.blocked}
          onChange={(value) => setDraft({ ...draft, blocked: value })}
        />
        <Button type="primary" onClick={() => table.setQuery(draft)}>
          查询
        </Button>
        <Button
          onClick={() => {
            setDraft({});
            table.resetQuery();
          }}
        >
          重置
        </Button>
        <div style={{ flex: 1 }} />
        <Button onClick={() => void refreshAll()}>刷新</Button>
      </Toolbar>

      <DataTable<DeviceRow>
        rowKey="id"
        columns={columns}
        source={{
          records: table.records,
          loading: table.loading,
          pagination: table.pagination,
          error: table.error,
          onRetry: table.reload,
        }}
      />

      <Modal
        title={`更新合规状态 · 设备 #${editing?.id ?? ''}`}
        open={editing !== null}
        onCancel={() => setEditing(null)}
        onOk={() => void submitCompliance()}
        confirmLoading={saving}
        okText="保存"
        cancelText="取消"
        width={620}
        destroyOnHidden
        mask={{ closable: false }}
      >
        {/* 不给 initialValues：值由上面的 useLayoutEffect 写入，留在 FormStore 里会被下次打开 merge 回来 */}
        <Form form={form} layout="vertical">
          <Form.Item name="status" label="合规状态" rules={[{ required: true, message: '请选择合规状态' }]}>
            <Select options={COMPLIANCE_OPTIONS} />
          </Form.Item>
          <Form.Item
            name="detail"
            label="合规详情"
            tooltip="写入 nxi_device.compliance_detail 的 JSON 对象，例如检查项与结论；留空表示清空"
            rules={[jsonRule('合规详情', 'object')]}
          >
            <Input.TextArea rows={6} className="nx-mono" placeholder='{"diskEncryption":true,"edrInstalled":false}' />
          </Form.Item>
        </Form>
      </Modal>

      <Drawer title="设备详情" size={720} open={detail !== null} onClose={() => setDetail(null)} destroyOnHidden>
        {detail ? (
          <>
            <KeyValue
              columns={2}
              items={[
                { label: '设备 ID', value: detail.id },
                { label: '用户 ID', value: detail.userId },
                { label: '设备名', value: detail.deviceName },
                { label: '浏览器', value: detail.browser },
                { label: '操作系统', value: detail.os },
                { label: '平台', value: detail.platform },
                { label: '指纹', value: <span className="nx-mono">{detail.fingerprint}</span> },
                { label: '最近 IP', value: <span className="nx-mono">{detail.lastSeenIp}</span> },
                {
                  label: '可信',
                  value: <StatusTag value={detail.trusted === 1 ? 'TRUSTED' : 'UNTRUSTED'} map={TRUST_MAP} />,
                },
                { label: '可信至', value: formatTime(detail.trustedUntil) },
                {
                  label: '黑名单',
                  value: <StatusTag value={detail.blocked === 1 ? 'BLOCKED' : 'OPEN'} map={BLOCK_MAP} />,
                },
                {
                  label: '合规状态',
                  value: <StatusTag value={detail.complianceStatus ?? 'UNKNOWN'} map={COMPLIANCE_MAP} />,
                },
                { label: '出现次数', value: detail.seenCount },
                { label: '首次发现', value: formatTime(detail.firstSeenAt) },
                { label: '最近活跃', value: formatTime(detail.lastSeenAt) },
                { label: 'User-Agent', value: detail.userAgent },
              ]}
            />
            <div style={{ marginTop: 20 }}>
              <Hint>合规详情</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={prettyJson(detail.complianceDetail) || '{}'} />
              </div>
            </div>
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

/**
 * 合规统计无法读取时的说明。
 *
 * 不使用笼统的「加载失败」：「没权限」需找管理员补角色，「请求失败」重试即可，
 * 且这两个接口都由同一条 requireAdmin() 控制，权限不足时下方设备列表同样为空。
 * 不说明时管理员会误认为该租户确实没有任何设备。
 */
function StatsNotice({
  state,
  message,
  onRetry,
}: {
  state: StatsState;
  message: string;
  onRetry: () => void;
}) {
  if (state !== 'denied' && state !== 'error') {
    return null;
  }
  return (
    <div style={{ marginBottom: 12 }}>
      <Alert
        type={state === 'denied' ? 'warning' : 'error'}
        showIcon
        title={state === 'denied' ? '合规统计读不到：当前账号不是租户管理员' : '合规统计加载失败'}
        description={
          state === 'denied'
            ? '设备台账与合规统计都要求租户管理员权限，所以下面的列表同样是空的。请让管理员在角色授权里把你加为租户管理员，再点重试。'
            : message
        }
        action={
          <Button size="small" onClick={onRetry}>
            重试
          </Button>
        }
      />
    </div>
  );
}
