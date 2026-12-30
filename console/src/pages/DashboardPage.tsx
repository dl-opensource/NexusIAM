import { useCallback, useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Alert, Badge, Button, Listy, Typography } from 'antd';
import { get, reasonOf, type PageResult } from '@/api/client';
import { inboxApi, type InboxMessage } from '@/api/inbox';
import { sessionApi, type MySessionSummary, type OnlineStats } from '@/api/session';
import { PageContainer } from '@/components/PageContainer';
import { SessionTable } from '@/components/SessionTable';
import { Hint, MetricGrid, SectionPanel, type MetricItem } from '@/components/ui';
import { useSession } from '@/store/session';
import { usePreferences } from '@/store/preferences';
import { formatTime } from '@/utils/format';
import { MESSAGE_CENTER, resolveMessageLink } from '@/utils/messageLink';

/**
 * 概览页的数据全部取自已有业务端点，没有为它单独造统计接口。
 *
 * 资源计数用 pageSize=1 的分页查询取 total；当前用户读不到的模块整块隐藏 ——
 * 普通用户看见自己看得见的，管理员看见全量，两者共用同一个页面。
 */
const RESOURCE_TILES = [
  { key: 'users', label: '用户', path: '/api/v1/users', permission: 'user:read' },
  { key: 'apps', label: '应用', path: '/api/v1/apps', permission: 'app:read' },
  { key: 'roles', label: '角色', path: '/api/v1/roles', permission: 'role:read' },
  { key: 'policies', label: '策略', path: '/api/v1/policies', permission: 'policy:read' },
  { key: 'sources', label: '身份源', path: '/api/v1/identity-sources', permission: 'idsource:read' },
];

export default function DashboardPage() {
  const { user, hasPermission } = useSession();
  const { tourSeen, openTour, closeTour } = usePreferences();
  const navigate = useNavigate();
  const [stats, setStats] = useState<OnlineStats | null>(null);
  const [summary, setSummary] = useState<MySessionSummary | null>(null);
  const [loadingSessions, setLoadingSessions] = useState(true);
  const [counts, setCounts] = useState<Record<string, number | null>>({});
  const [messages, setMessages] = useState<InboxMessage[]>([]);
  const [unread, setUnread] = useState<number | null>(null);
  const [inboxError, setInboxError] = useState<string | null>(null);

  const loadSessions = useCallback(async () => {
    setLoadingSessions(true);
    try {
      setSummary(await sessionApi.mine());
    } catch {
      setSummary(null);
    } finally {
      setLoadingSessions(false);
    }
  }, []);

  /**
   * 站内信两个接口都是 {@code silent: true}，失败时不弹全局提示，
   * 因此这里必须自行保留原因：未读数退回 null（指标渲染为 —，不是 0），
   * 列表退回空并把原因交给 emptyText。否则接口失败即显示「暂无消息」，
   * 把「读取失败」表现为「确实没有」，用户会误认为治理通知未发出。
   */
  const loadInbox = useCallback(() => {
    setInboxError(null);
    inboxApi
      .unreadCount()
      .then((value) => setUnread(value?.unread ?? 0))
      .catch((error: unknown) => {
        setUnread(null);
        setInboxError(reasonOf(error));
      });
    inboxApi
      .messages({ pageNum: 1, pageSize: 6 })
      .then((page: PageResult<InboxMessage>) => setMessages(page?.records ?? []))
      .catch((error: unknown) => {
        setMessages([]);
        setInboxError(reasonOf(error));
      });
  }, []);

  const canViewTenantStats = hasPermission('session:read');
  const visibleTiles = useMemo(
    () => RESOURCE_TILES.filter((tile) => hasPermission(tile.permission)),
    [hasPermission],
  );

  useEffect(() => {
    void loadSessions();
    if (canViewTenantStats) {
      sessionApi.onlineStats().then(setStats).catch(() => setStats(null));
    }
    loadInbox();

    visibleTiles.forEach((tile) => {
      get<{ total?: number }>(tile.path, { pageNum: 1, pageSize: 1 }, { silent: true })
        .then((page) => setCounts((previous) => ({ ...previous, [tile.key]: page?.total ?? null })))
        .catch(() => setCounts((previous) => ({ ...previous, [tile.key]: null })));
    });
  }, [loadSessions, loadInbox, canViewTenantStats, visibleTiles]);

  const revoke = async (sessionId: string) => {
    await sessionApi.revokeMine(sessionId);
    await loadSessions();
  };

  const tenantMetrics: MetricItem[] = canViewTenantStats
    ? [
        { label: '租户在线用户', value: stats?.onlineUsers },
        { label: '活跃会话总数', value: stats?.activeSessions },
        { label: '高风险会话', value: stats?.highRiskSessions, tone: positive(stats?.highRiskSessions) },
        { label: '疑似劫持', value: stats?.hijackSuspectedSessions, tone: positive(stats?.hijackSuspectedSessions) },
      ]
    : [];

  const sessionMetrics: MetricItem[] = [
    { label: '我的活跃会话', value: summary?.activeCount, hint: `${summary?.deviceCount ?? 0} 台设备` },
    ...tenantMetrics,
    { label: '未读消息', value: unread, tone: positive(unread) },
  ];

  return (
    <PageContainer
      title="概览"
      description={
        user
          ? `${user.displayName || user.username} · ${user.tenantName || user.tenantCode || '默认租户'}`
          : undefined
      }
    >
      {/*
        该邀请仅对首次访问的用户显示。采用可关闭横幅而非自动弹出遮罩：
        控制台是每天要用的工具，开局挡住内容会打断管理员本来要做的事。
        关掉之后不再出现，想重看走命令面板的「界面导览」。
      */}
      {tourSeen ? null : (
        <Alert
          type="info"
          showIcon
          closable={{ onClose: closeTour }}
          style={{ marginBottom: 16 }}
          title="第一次用这个控制台？"
          description="六步认识导航、命令面板、租户切换与外观设置，约四十秒。可从命令面板重看。"
          action={
            <Button size="small" type="primary" onClick={openTour}>
              开始导览
            </Button>
          }
        />
      )}
      <div style={{ marginBottom: 16 }}>
        <MetricGrid items={sessionMetrics} />
      </div>
      {visibleTiles.length > 0 ? (
        <div style={{ marginBottom: 16 }}>
          <MetricGrid items={visibleTiles.map((tile) => ({ label: tile.label, value: counts[tile.key] }))} />
        </div>
      ) : null}

      <div className="nx-cols-main-side">
        <SectionPanel
          title="我的活跃会话"
          description={
            summary?.earliestExpireAt
              ? `最早到期的会话将于 ${formatTime(summary.earliestExpireAt)} 结束`
              : undefined
          }
          extra={
            <Button size="small" onClick={() => void loadSessions()} loading={loadingSessions}>
              刷新
            </Button>
          }
        >
          <SessionTable
            sessions={summary?.sessions ?? []}
            loading={loadingSessions}
            onRevoke={revoke}
          />
        </SectionPanel>

        <SectionPanel
          title="站内信"
          extra={
            <>
              {(unread ?? 0) > 0 ? <Badge count={unread} overflowCount={99} color="var(--nx-danger)" /> : null}
              <Typography.Link style={{ fontSize: 12 }} onClick={() => navigate(MESSAGE_CENTER)}>
                消息中心
              </Typography.Link>
            </>
          }
          bodyStyle={{ padding: 0 }}
        >
          {messages.length === 0 ? (
            <div className="nx-empty">
              {inboxError ? (
                <>
                  <div>站内信读取失败：{inboxError}</div>
                  <Button size="small" style={{ marginTop: 8 }} onClick={loadInbox}>
                    重试
                  </Button>
                </>
              ) : (
                '暂无消息'
              )}
            </div>
          ) : (
            <Listy
              className="nx-inbox-list"
              items={messages}
              rowKey="id"
              itemRender={(item) => {
                // 概览只取最新六条，正文与已读状态都在消息中心里维护，这里不重复做一遍
                const link = item.linkUrl ? resolveMessageLink(item.linkUrl, hasPermission) : null;
                return (
                  <>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'baseline' }}>
                      {item.readFlag ? null : (
                        <span style={{ width: 6, height: 6, background: 'var(--nx-black)', flexShrink: 0 }} />
                      )}
                      <Typography.Link
                        strong={!item.readFlag}
                        style={{ fontSize: 13 }}
                        onClick={() => navigate(MESSAGE_CENTER)}
                      >
                        {item.title || '(无标题)'}
                      </Typography.Link>
                    </div>
                    {item.content ? (
                      <div style={{ marginTop: 4, color: 'var(--nx-muted)', fontSize: 12, lineHeight: 1.6 }}>
                        {item.content}
                      </div>
                    ) : null}
                    <div style={{ marginTop: 4, display: 'flex', gap: 8, alignItems: 'center' }}>
                      <Hint>{formatTime(item.createdAt)}</Hint>
                      {link ? (
                        link.external ? (
                          <Typography.Link
                            style={{ fontSize: 12 }}
                            href={link.href}
                            target="_blank"
                            rel="noreferrer"
                          >
                            前往处理
                          </Typography.Link>
                        ) : (
                          <Typography.Link style={{ fontSize: 12 }} onClick={() => navigate(link.href)}>
                            前往处理
                          </Typography.Link>
                        )
                      ) : null}
                    </div>
                  </>
                );
              }}
            />
          )}
        </SectionPanel>
      </div>
    </PageContainer>
  );
}

function positive(value?: number | null): 'danger' | undefined {
  return value != null && value > 0 ? 'danger' : undefined;
}
