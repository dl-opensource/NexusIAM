import { useCallback, useEffect, useState } from 'react';
import { Button, Drawer, Input, Select, Space, Tooltip, type TableColumnsType } from 'antd';
import { del, get, type PageResult } from '@/api/client';
import { sessionApi, type OnlineStats, type SessionRecord } from '@/api/session';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { SubjectIdField } from '@/components/SubjectIdField';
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
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime, relativeTime } from '@/utils/format';

interface SessionFilters {
  /** 主体主键：USER 是用户 ID，SERVICE_ACCOUNT / AGENT 分别是各自表的主键（后端按 principal_id 存的就是主体的 id） */
  userId?: number;
  principalType?: string;
  status?: string;
  riskLevel?: string;
  ip?: string;
}

const PRINCIPAL_TYPES = [
  { label: '用户', value: 'USER' },
  { label: '服务账号', value: 'SERVICE_ACCOUNT' },
  { label: 'Agent', value: 'AGENT' },
];

// SessionService.page 在 status 为空时一律只查 ACTIVE，所以这里不提供"全部状态"这一项
const STATUSES = [
  { label: '活跃', value: 'ACTIVE' },
  { label: '已过期', value: 'EXPIRED' },
  { label: '已撤销', value: 'REVOKED' },
];

const RISK_LEVELS = [
  { label: '低风险', value: 'LOW' },
  { label: '中风险', value: 'MEDIUM' },
  { label: '高风险', value: 'HIGH' },
  { label: '严重', value: 'CRITICAL' },
];

/**
 * 下线原因的中文标签，键集与后端 {@code SessionPort.REASONS} 逐一对应、顺序也一致。
 *
 * <p>不能把 {@code logoutReason} 的英文枚举原样渲染：{@code PASSWORD_CHANGED}、
 * {@code TENANT_SWITCH} 这类词需要推测，而这个字段是「这条会话为什么结束」的唯一答案。</p>
 *
 * <p>后端加了新原因而前端漏了键时，回落到原样展示而不是留空：词表是后端说了算的，
 * 缺少标签不应导致整列数据不显示（照 {@code AuditPage} 的 {@code CATEGORY_TEXT} 做法）。</p>
 */
const LOGOUT_REASON_TEXT: Record<string, string> = {
  USER: '用户自助登出',
  ADMIN: '管理员强制下线',
  TIMEOUT: '超时到期',
  SLO: '单点登出',
  HIJACK: '疑似会话劫持',
  CONCURRENT: '超出并发上限被挤掉',
  PASSWORD_CHANGED: '口令变更后下线',
  RP_LOGOUT: '应用发起登出（RP-Initiated）',
  FORCE_AUTHN: '应用要求强制重新认证',
  TENANT_SWITCH: '跨租户访问被拒',
  ALERT: 'UEBA 告警自动处置',
};

function logoutReasonText(value?: string | null): string | undefined {
  if (!value) {
    return undefined;
  }
  return LOGOUT_REASON_TEXT[value] ?? value;
}

/** 空串会被 axios 原样带上，Spring 把 "" 转 Long 会直接 400，发请求前先剔掉 */
function prune(values: object): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(values)) {
    if (value !== undefined && value !== null && value !== '') {
      result[key] = value;
    }
  }
  return result;
}

function tone(value?: number | null): 'danger' | undefined {
  return value != null && value > 0 ? 'danger' : undefined;
}

export default function SessionsPage() {
  const { hasPermission } = useSession();
  const [stats, setStats] = useState<OnlineStats | null>(null);
  const [draft, setDraft] = useState<SessionFilters>({});
  const [detail, setDetail] = useState<SessionRecord | null>(null);
  const canRevoke = hasPermission('session:revoke');

  const table = usePagedTable<SessionRecord, SessionFilters>(
    async (query) => get<PageResult<SessionRecord>>('/api/v1/sessions', prune(query)),
    { pageSize: 20 },
  );

  const loadStats = useCallback(() => {
    sessionApi
      .onlineStats()
      .then(setStats)
      .catch(() => setStats(null));
  }, []);

  useEffect(() => {
    loadStats();
  }, [loadStats]);

  const refreshAll = useCallback(async () => {
    loadStats();
    await table.reload();
  }, [loadStats, table]);

  const revoke = async (record: SessionRecord) => {
    try {
      await sessionApi.revoke(record.id, 'ADMIN', false);
      toastSuccess('会话已强制下线');
      await refreshAll();
    } catch {
      // axios 拦截器已经弹出错误提示
    }
  };

  const singleLogout = async (record: SessionRecord) => {
    try {
      await sessionApi.slo(record.id);
      toastSuccess('单点登出已发起，参与 SSO 的应用会收到登出通知');
      await refreshAll();
    } catch {
      // 同上
    }
  };

  const revokeAllOfUser = async (record: SessionRecord) => {
    try {
      await del<void>(`/api/v1/sessions/user/${record.userId}`, { reason: 'ADMIN' });
      toastSuccess(`用户 ${record.principalName ?? record.userId} 的全部会话已下线`);
      await refreshAll();
    } catch {
      // 同上
    }
  };

  const metrics: MetricItem[] = [
    { label: '活跃会话', value: stats?.activeSessions },
    { label: '在线用户', value: stats?.onlineUsers },
    { label: '高风险会话', value: stats?.highRiskSessions, tone: tone(stats?.highRiskSessions) },
    { label: '严重风险会话', value: stats?.criticalRiskSessions, tone: tone(stats?.criticalRiskSessions) },
    { label: '疑似劫持', value: stats?.hijackSuspectedSessions, tone: tone(stats?.hijackSuspectedSessions) },
    { label: '可信设备', value: stats?.trustedDevices },
  ];

  const columns: TableColumnsType<SessionRecord> = [
    {
      title: '主体',
      dataIndex: 'principalName',
      render: (_, record) => (
        <div>
          <div>{record.principalName || '-'}</div>
          <Hint>
            {[record.principalType, record.sessionType, record.userId == null ? null : `UID ${record.userId}`]
              .filter(Boolean)
              .join(' · ')}
          </Hint>
        </div>
      ),
    },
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
    {
      title: '来源',
      dataIndex: 'ip',
      render: (_, record) => (
        <div>
          <div className="nx-mono" style={{ fontSize: 12 }}>
            {record.ip || '-'}
          </div>
          <Hint>{record.geoLocation}</Hint>
        </div>
      ),
    },
    {
      title: '认证方式',
      dataIndex: 'authMethod',
      width: 130,
      render: (_, record) => (
        <Space size={4}>
          <span>{record.authMethod || '-'}</span>
          {record.mfaUsed ? <Hint>+ {record.mfaUsed}</Hint> : null}
        </Space>
      ),
    },
    {
      title: '风险',
      dataIndex: 'riskLevel',
      width: 150,
      render: (_, record) => (
        <Space size={4}>
          <StatusTag value={record.riskLevel} fallback="未评估" />
          {record.hijackSuspected === 1 ? (
            <StatusTag value="ANOMALY" map={{ ANOMALY: { text: '疑似劫持' } }} />
          ) : null}
        </Space>
      ),
    },
    { title: '状态', dataIndex: 'status', width: 90, render: (value: string) => <StatusTag value={value} /> },
    { title: '登录时间', dataIndex: 'loginAt', width: 170, render: (value: string) => formatTime(value) },
    { title: '最近访问', dataIndex: 'lastAccessAt', width: 120, render: (value: string) => relativeTime(value) },
    { title: '绝对到期', dataIndex: 'absoluteExpireAt', width: 170, render: (value: string) => formatTime(value) },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: canRevoke ? 330 : 70,
      render: (_, record) => {
        const active = record.status === 'ACTIVE';
        // Space 按 Children.toArray 排布子项，Fragment 会被当成一个整体，所以要摊平成数组
        const destructive =
          canRevoke && active
            ? [
                <Tooltip
                  key="revoke"
                  title="只让 IAM 侧的会话令牌失效，已 SSO 登录的应用不会收到通知，用户在各应用里可能仍是登录态"
                >
                  <span>
                    <ConfirmAction
                      title="强制下线该会话？"
                      description="仅终止 IAM 本地会话，不通知已登录的应用。"
                      onConfirm={() => revoke(record)}
                    >
                      强制下线
                    </ConfirmAction>
                  </span>
                </Tooltip>,
                <Tooltip
                  key="slo"
                  title="终止会话的同时，向本次 SSO 登录过的每个应用发送 Back-Channel 登出通知，做到全链路一起退出"
                >
                  <span>
                    <ConfirmAction
                      title="对该会话发起单点登出？"
                      description="除了终止 IAM 会话，还会向参与本次 SSO 的各应用发送登出通知。"
                      onConfirm={() => singleLogout(record)}
                    >
                      单点登出
                    </ConfirmAction>
                  </span>
                </Tooltip>,
                ...(record.userId == null
                  ? []
                  : [
                      <Tooltip key="revoke-all" title="终止该用户名下的所有会话，不只是当前这一条">
                        <span>
                          <ConfirmAction
                            title="下线该用户的全部会话？"
                            description="该用户在所有设备与应用上的登录态都会被清除。"
                            onConfirm={() => revokeAllOfUser(record)}
                          >
                            下线全部
                          </ConfirmAction>
                        </span>
                      </Tooltip>,
                    ]),
              ]
            : [];
        return (
          <Space size={2} wrap>
            <Button type="link" size="small" onClick={() => setDetail(record)}>
              详情
            </Button>
            {destructive}
          </Space>
        );
      },
    },
  ];

  return (
    <PageContainer
      title="在线会话"
      description="当前租户的会话注册表，可强制下线、发起单点登出，或一次性清掉某个用户的全部登录态"
    >
      <div style={{ marginBottom: 16 }}>
        <MetricGrid items={metrics} />
      </div>

      <Toolbar>
        <Select
          allowClear
          placeholder="主体类型"
          style={{ width: 140 }}
          options={PRINCIPAL_TYPES}
          value={draft.principalType}
          onChange={(value) => setDraft({ ...draft, principalType: value, userId: undefined })}
        />
        <SubjectIdField
          subjectType={draft.principalType}
          value={draft.userId}
          onChange={(next) => setDraft({ ...draft, userId: next })}
          style={{ width: 220 }}
          placeholder="主体"
        />
        <Select
          allowClear
          placeholder="会话状态（默认活跃）"
          style={{ width: 170 }}
          options={STATUSES}
          value={draft.status}
          onChange={(value) => setDraft({ ...draft, status: value })}
        />
        <Select
          allowClear
          placeholder="风险等级"
          style={{ width: 130 }}
          options={RISK_LEVELS}
          value={draft.riskLevel}
          onChange={(value) => setDraft({ ...draft, riskLevel: value })}
        />
        <Input
          allowClear
          placeholder="来源 IP（精确匹配）"
          style={{ width: 180 }}
          value={draft.ip ?? ''}
          onChange={(event) => setDraft({ ...draft, ip: event.target.value })}
          onPressEnter={() => table.setQuery(draft)}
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

      <DataTable<SessionRecord>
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

      <Drawer title="会话详情" size={720} open={detail !== null} onClose={() => setDetail(null)} destroyOnHidden>
        {detail ? (
          <>
            <KeyValue
              columns={2}
              items={[
                { label: '会话 ID', value: <span className="nx-mono">{detail.id}</span> },
                { label: '状态', value: <StatusTag value={detail.status} /> },
                { label: '主体', value: detail.principalName },
                { label: '主体类型', value: detail.principalType },
                { label: '会话类型', value: detail.sessionType },
                { label: '用户 ID', value: detail.userId },
                { label: '来源 IP', value: <span className="nx-mono">{detail.ip}</span> },
                { label: '地理位置', value: detail.geoLocation },
                { label: '设备指纹', value: <span className="nx-mono">{detail.deviceFp}</span> },
                { label: '设备名', value: detail.deviceName },
                { label: '浏览器 / 系统', value: [detail.browser, detail.os].filter(Boolean).join(' · ') },
                { label: 'User-Agent', value: detail.userAgent },
                { label: '认证方式', value: detail.authMethod },
                { label: 'MFA', value: detail.mfaUsed },
                {
                  label: '风险等级',
                  value: <StatusTag value={detail.riskLevel} fallback="未评估" />,
                },
                { label: '疑似劫持', value: detail.hijackSuspected === 1 ? '是' : '否' },
                { label: '登录时间', value: formatTime(detail.loginAt) },
                { label: '最近访问', value: formatTime(detail.lastAccessAt) },
                { label: '绝对到期', value: formatTime(detail.absoluteExpireAt) },
                { label: '空闲到期', value: formatTime(detail.idleExpireAt) },
                { label: '登出时间', value: formatTime(detail.logoutAt) },
                { label: '登出原因', value: logoutReasonText(detail.logoutReason) },
              ]}
            />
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
