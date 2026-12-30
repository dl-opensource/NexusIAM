import { useEffect, useState } from 'react';
import { Alert, Button, Descriptions, Modal, Space, Typography } from 'antd';
import { Link, useParams } from 'react-router-dom';
import { get, reasonOf } from '@/api/client';
import {
  provisioningApi,
  type ProvisioningDelivery,
  type ProvisioningProbeResult,
} from '@/api/provisioning';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { Hint, JsonBlock, StatusTag } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';

const STATUS_OPTIONS = [
  { label: '待投递（PENDING）', value: 'PENDING' },
  { label: '成功（SUCCESS）', value: 'SUCCESS' },
  { label: '失败待重试（FAILED）', value: 'FAILED' },
  { label: '已放弃（DEAD）', value: 'DEAD' },
  { label: '已跳过（SKIPPED）', value: 'SKIPPED' },
];

/**
 * 状态文案只描述<b>台账自己的结论</b>，不替下游解释。
 *
 * 刻意没有「成功」以外的绿色：{@code FAILED} 会自己重试，{@code DEAD} 才需要人介入，
 * 两者都标成红色会让「明早会好」和「永远不会好」看起来一样。
 */
const STATUS_MAP: Record<string, { text: string; color?: string }> = {
  PENDING: { text: '待投递', color: 'blue' },
  SUCCESS: { text: '成功', color: 'green' },
  FAILED: { text: '失败待重试', color: 'orange' },
  DEAD: { text: '已放弃', color: 'red' },
  SKIPPED: { text: '已跳过', color: 'default' },
};

const OPERATION_MAP: Record<string, string> = {
  UPSERT: '新建/更新',
  DEACTIVATE: '停用',
  DELETE: '删除',
};

const EVENT_LABEL: Record<string, string> = {
  'user.created': '创建用户',
  'user.updated': '更新用户',
  'user.activated': '启用用户',
  'user.unlocked': '解锁用户',
  'user.suspended': '停用用户',
  'user.offboarded': '离职',
  'user.locked': '锁定用户',
  'user.deleted': '删除用户',
};

interface AppBrief {
  id: number;
  code?: string;
  name?: string;
  protocol?: string;
  provisioningEnabled?: boolean;
}

function textOf(value: unknown, fallback = '-'): string {
  return value == null || value === '' ? fallback : String(value);
}

/** 载荷是 JSON 字符串，能解析就按对象展示，解析不了原样给出去（下游可能返回非 JSON 的错误页）。 */
function parsed(value?: string | null): unknown {
  if (value == null || value.trim() === '') {
    return null;
  }
  try {
    return JSON.parse(value);
  } catch {
    return value;
  }
}

/**
 * 应用的开通投递日志。
 *
 * <p>路由挂在 {@code /sso/apps/:id/provisioning} 而不是做成独立的一级菜单：
 * 投递记录天然属于某个应用，脱离应用查看「谁被推送到哪」的流水没有意义，
 * 而且会把「哪些应用配置了推送」这一信息隐藏到另一个页面。</p>
 *
 * <p>本页只读 + 两个手工动作（重推、全量同步）与一个连通性自检。三者都会使服务器
 * 主动向外部地址发送请求，因此统一按 {@code app:write} 控制：权限点放行不等于目标地址可信。</p>
 */
export default function AppProvisioningPage() {
  const params = useParams<{ id: string }>();
  const appId = Number(params.id);
  const { hasPermission } = useSession();
  const canWrite = hasPermission('app:write');

  const [app, setApp] = useState<AppBrief | null>(null);
  const [appError, setAppError] = useState<string | null>(null);
  const [payload, setPayload] = useState<ProvisioningDelivery | null>(null);
  const [payloadLoading, setPayloadLoading] = useState(false);
  const [probe, setProbe] = useState<ProvisioningProbeResult | null>(null);
  const [busy, setBusy] = useState<'sync' | 'test' | null>(null);

  useEffect(() => {
    if (!Number.isFinite(appId) || appId <= 0) {
      setAppError('应用 ID 无效');
      return;
    }
    get<AppBrief>(`/api/v1/apps/${appId}`, undefined, { silent: true })
      .then((detail) => {
        setApp(detail);
        setAppError(null);
      })
      .catch((error: unknown) => setAppError(reasonOf(error)));
  }, [appId]);

  const openPayload = async (record: ProvisioningDelivery) => {
    setPayloadLoading(true);
    try {
      setPayload(await provisioningApi.detail(appId, record.id));
    } catch {
      // 拦截器已提示
    } finally {
      setPayloadLoading(false);
    }
  };

  const runSync = async (reload: () => void) => {
    setBusy('sync');
    try {
      const result = await provisioningApi.sync(appId);
      toastSuccess(
        `已为 ${result.queued} 个用户入队，当前仍有 ${result.outstanding} 条待投递；后台会按退避策略逐条推送`,
      );
      reload();
    } catch {
      // 拦截器已提示
    } finally {
      setBusy(null);
    }
  };

  const runProbe = async () => {
    setBusy('test');
    try {
      setProbe(await provisioningApi.test(appId));
    } catch {
      // 拦截器已提示（例如开通参数缺 endpoint 时后端直接 400）
    } finally {
      setBusy(null);
    }
  };

  if (appError) {
    return (
      <Alert
        type="warning"
        showIcon
        title="读不到这个应用"
        description={
          <>
            {appError}。返回 <Link to="/sso/apps">应用列表</Link> 重新选择。
          </>
        }
      />
    );
  }

  const config: CrudConfig<ProvisioningDelivery> = {
    title: app ? `开通投递日志 · ${app.name ?? app.code ?? appId}` : '开通投递日志',
    description:
      '每一次「把某个账号推送给下游应用」都记录一行：主体、触发的身份事件、使用的动作、对方返回的结果。失败会按指数退避自动重试，用尽次数后转「已放弃」等待人工重推。',
    api: `/api/v1/apps/${appId}/provisioning/deliveries`,
    permission: { write: 'app:write' },
    // 台账是 append-only 的运行记录：不存在「删除一条投递」的操作，
    // 删除即等于销毁该次推送内容的唯一证据
    rowDeletable: () => false,
    columns: [
      { title: '时间', dataIndex: 'createdAt', width: 170, time: true },
      {
        title: '用户',
        dataIndex: 'username',
        width: 190,
        render: (value, record) => (
          <div>
            <div>{textOf(value)}</div>
            <Hint>
              ID {record.userId} · {record.matchAttribute ?? 'externalId'}=
              <span className="nx-mono">{textOf(record.matchValue)}</span>
            </Hint>
          </div>
        ),
      },
      {
        title: '触发事件',
        dataIndex: 'eventType',
        width: 130,
        render: (value) => (value ? EVENT_LABEL[String(value)] ?? String(value) : '手工全量同步'),
      },
      {
        title: '动作',
        dataIndex: 'operation',
        width: 110,
        render: (value) => OPERATION_MAP[String(value ?? '')] ?? textOf(value),
      },
      {
        title: '状态',
        dataIndex: 'status',
        width: 120,
        render: (value) => <StatusTag value={String(value ?? '')} map={STATUS_MAP} />,
      },
      {
        title: '下游响应',
        dataIndex: 'responseStatus',
        width: 190,
        render: (value, record) => (
          <div>
            <div className="nx-mono">
              {record.requestMethod ?? '-'} {textOf(value, '')}
              {record.durationMs != null ? ` · ${record.durationMs}ms` : ''}
            </div>
            {record.remoteId ? <Hint>远端 ID {record.remoteId}</Hint> : null}
          </div>
        ),
      },
      {
        title: '尝试',
        dataIndex: 'attempts',
        width: 80,
        render: (value, record) => (
          <div>
            <div>{textOf(value, '0')}</div>
            {record.nextRetryAt ? <Hint>下次重试 {record.nextRetryAt}</Hint> : null}
          </div>
        ),
      },
      {
        title: '结果说明',
        dataIndex: 'errorMessage',
        render: (value, record) => {
          const message = value ?? record.responseBody;
          return message == null || message === '' ? (
            <Hint>—</Hint>
          ) : (
            <Typography.Paragraph
              style={{ marginBottom: 0, maxWidth: 420 }}
              ellipsis={{ rows: 2, tooltip: String(message) }}
            >
              {String(message)}
            </Typography.Paragraph>
          );
        },
      },
    ],
    filters: [{ name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 190 }],
    toolbarExtra: ({ reload }) => (
      <Space wrap>
        <Link to="/sso/apps">
          <Button>返回应用</Button>
        </Link>
        <Button
          disabled={!canWrite || app?.provisioningEnabled !== true}
          loading={busy === 'sync'}
          onClick={() => void runSync(reload)}
          title={app?.provisioningEnabled === true ? undefined : '该应用未开启账号同步'}
        >
          全量同步
        </Button>
        <Button
          disabled={!canWrite}
          loading={busy === 'test'}
          onClick={() => void runProbe()}
          title={canWrite ? '只读下游 /Users，用来确认地址与令牌是否可用' : '连通性自检会让服务器向该地址发请求，需要 app:write'}
        >
          连通性自检
        </Button>
      </Space>
    ),
    actions: [
      {
        key: 'payload',
        label: '载荷',
        run: (record) => openPayload(record),
      },
      {
        key: 'retry',
        label: '重推',
        permission: 'app:write',
        visible: (record) => record.status !== 'PENDING',
        confirm: {
          title: '重新投递这一条？',
          description:
            '会把尝试次数清零并立即进入队列，下一轮调度就会发送。上次的失败原因会写进审计，不会留在这条记录上。',
        },
        run: async (record) => {
          await provisioningApi.retry(appId, record.id);
          toastSuccess('已重新入队');
        },
      },
    ],
    detailExtra: (record) => [
      { label: '请求地址', value: record.requestUrl },
      { label: '远端账号 ID', value: record.remoteId },
      { label: '查重属性', value: record.matchAttribute },
      { label: '查重值', value: record.matchValue },
      { label: '下次重试', value: record.nextRetryAt },
      { label: '响应体', value: record.responseBody ? <JsonBlock value={parsed(record.responseBody)} maxHeight={200} /> : undefined },
    ],
  };

  return (
    <>
      {app ? (
        <Alert
          type={app.provisioningEnabled ? 'info' : 'warning'}
          showIcon
          style={{ marginBottom: 14 }}
          title={
            app.provisioningEnabled
              ? `已开启账号同步：本租户用户的创建、改资料、停用、删除都会推送到该应用配置的下游 SCIM 端点。`
              : `该应用尚未开启「账号同步」，这里不会出现新的投递记录（历史记录保留）。`
          }
          description={
            app.provisioningEnabled ? (
              <span>
                推送范围是<b>本租户未删除的全部用户</b>，与「谁被授权用 SSO 登录」是两件事（后者由应用的授权模式决定）。
                凭据只存在于出站请求头，本页任何位置都不会出现明文令牌。
              </span>
            ) : (
              <span>
                到 <Link to="/sso/apps">应用列表</Link> 打开它的编辑弹窗，勾上「账号同步」并填写 SCIM 开通参数后保存即可。
              </span>
            )
          }
        />
      ) : null}

      <CrudPage<ProvisioningDelivery> {...config} />

      <Modal
        title="本次投递的请求与响应"
        open={payload !== null}
        onCancel={() => setPayload(null)}
        footer={
          <Button type="primary" onClick={() => setPayload(null)}>
            关闭
          </Button>
        }
        width={760}
        destroyOnHidden
        loading={payloadLoading}
      >
        {payload ? (
          <>
            <Descriptions
              size="small"
              column={2}
              style={{ marginBottom: 12 }}
              items={[
                { key: 'user', label: '用户', children: textOf(payload.username) },
                {
                  key: 'operation',
                  label: '动作',
                  children: OPERATION_MAP[String(payload.operation ?? '')] ?? textOf(payload.operation),
                },
                {
                  key: 'request',
                  label: '请求',
                  children: (
                    <span className="nx-mono">
                      {textOf(payload.requestMethod)} {textOf(payload.requestUrl)}
                    </span>
                  ),
                },
                { key: 'status', label: '响应状态', children: textOf(payload.responseStatus) },
              ]}
            />
            <Hint>请求载荷（SCIM User）</Hint>
            <div style={{ marginTop: 6 }}>
              {payload.requestBody ? (
                <JsonBlock value={parsed(payload.requestBody)} maxHeight={260} />
              ) : (
                <Hint>这次投递没有请求体（DELETE 不带载荷）</Hint>
              )}
            </div>
            <div style={{ marginTop: 14 }}>
              <Hint>下游响应</Hint>
              <div style={{ marginTop: 6 }}>
                {payload.responseBody ? (
                  <JsonBlock value={parsed(payload.responseBody)} maxHeight={200} />
                ) : (
                  <Hint>{payload.errorMessage ?? '下游没有返回响应体'}</Hint>
                )}
              </div>
            </div>
          </>
        ) : null}
      </Modal>

      <Modal
        title="连通性自检"
        open={probe !== null}
        onCancel={() => setProbe(null)}
        footer={
          <Button type="primary" onClick={() => setProbe(null)}>
            关闭
          </Button>
        }
        destroyOnHidden
      >
        {probe ? (
          <Alert
            type={probe.success ? 'success' : 'error'}
            showIcon
            title={probe.success ? '下游可达' : '下游不可达'}
            description={
              <>
                <div>{probe.message}</div>
                <Hint>
                  HTTP {probe.status} · 耗时 {probe.durationMs}ms。自检只读一条用户，不会改动下游数据，也不会写进投递日志。
                </Hint>
              </>
            }
          />
        ) : null}
      </Modal>
    </>
  );
}
