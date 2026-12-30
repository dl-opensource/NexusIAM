import { Space, type TableColumnsType } from 'antd';
import type { SessionInfo } from '@/api/session';
import { DataTable } from '@/components/DataTable';
import { ConfirmAction, Hint, StatusTag } from '@/components/ui';
import { formatTime, relativeTime } from '@/utils/format';

/**
 * 会话列表。概览页与个人设置共用同一套列定义，
 * 避免一处增加「疑似劫持」标记后另一处仍为旧版本。
 */
export function SessionTable({
  sessions,
  loading,
  onRevoke,
  revokeText = '终止',
  rowKey = 'sessionId',
}: {
  sessions: SessionInfo[];
  loading: boolean;
  onRevoke: (sessionId: string) => Promise<unknown>;
  revokeText?: string;
  rowKey?: string;
}) {
  const columns: TableColumnsType<SessionInfo> = [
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
      render: (value: string, record) => (
        <Space size={4}>
          <span>{value || '-'}</span>
          {record.mfaUsed ? <Hint>+ {record.mfaUsed}</Hint> : null}
        </Space>
      ),
    },
    {
      title: '风险',
      dataIndex: 'riskLevel',
      render: (value: string, record) => (
        <Space size={4}>
          <StatusTag value={value} />
          {record.hijackSuspected ? <StatusTag value="ANOMALY" map={{ ANOMALY: { text: '疑似劫持' } }} /> : null}
        </Space>
      ),
    },
    { title: '登录时间', dataIndex: 'loginAt', render: (value: string) => formatTime(value) },
    { title: '最近访问', dataIndex: 'lastAccessAt', render: (value: string) => relativeTime(value) },
    { title: '到期', dataIndex: 'absoluteExpireAt', render: (value: string) => formatTime(value) },
    {
      title: '操作',
      key: 'action',
      render: (_, record) => (
        <ConfirmAction
          title={`${revokeText}该会话？`}
          description="该设备上的登录状态会立即失效"
          onConfirm={() => onRevoke(record.sessionId)}
        >
          {revokeText}
        </ConfirmAction>
      ),
    },
  ];

  return (
    <DataTable<SessionInfo>
      rowKey={rowKey}
      size="small"
      columns={columns}
      source={{ records: sessions, loading, pagination: false }}
    />
  );
}
