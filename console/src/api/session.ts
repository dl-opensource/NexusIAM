import { del, get, post, type PageResult } from './client';

/** com.nexusiam.session.spi.SessionPort.SessionInfo */
export interface SessionInfo {
  sessionId: string;
  tenantId?: number;
  userId?: number;
  principalName?: string;
  principalType?: string;
  ip?: string;
  geoLocation?: string;
  deviceFingerprint?: string;
  deviceName?: string;
  browser?: string;
  os?: string;
  userAgent?: string;
  authMethod?: string;
  mfaUsed?: string;
  riskLevel?: string;
  hijackSuspected?: boolean;
  loginAt?: string;
  lastAccessAt?: string;
  absoluteExpireAt?: string;
  idleExpireAt?: string;
  status?: string;
  logoutReason?: string;
}

/** SessionService.mySessionSummary */
export interface MySessionSummary {
  activeCount?: number;
  deviceCount?: number;
  hijackSuspectedCount?: number;
  earliestExpireAt?: string;
  sessions?: SessionInfo[];
}

/** SessionService.onlineStats，普通用户拿到的是本租户口径 */
export interface OnlineStats {
  activeSessions?: number;
  onlineUsers?: number;
  criticalRiskSessions?: number;
  highRiskSessions?: number;
  hijackSuspectedSessions?: number;
  trustedDevices?: number;
  /** DeviceMapper.countByCompliance 的分组行：k=合规状态（可能为 null），c=设备数 */
  compliance?: ComplianceCount[];
}

export interface ComplianceCount {
  k?: string | null;
  c?: number;
}

/**
 * 后端 GET /api/v1/sessions 的分页行，对应 com.nexusiam.session.impl.entity.SessionEntity。
 *
 * 刻意与 {@link SessionInfo} 分成两个类型：SessionInfo 是 SessionPort 的对外投影
 * （sessionId / deviceFingerprint / hijackSuspected 布尔），而管理侧列表直接把实体返回了
 * （id / deviceFp / hijackSuspected 0|1）。混用不会报错，只会让 rowKey 和"终止会话"
 * 拿到 undefined，请求打到 /api/v1/sessions/undefined 上。
 */
export interface SessionRecord {
  id: string;
  tenantId?: number;
  userId?: number | null;
  principalName?: string | null;
  principalType?: string | null;
  /** WEB / API / PROTOCOL */
  sessionType?: string | null;
  ip?: string | null;
  geoLocation?: string | null;
  deviceFp?: string | null;
  deviceName?: string | null;
  userAgent?: string | null;
  browser?: string | null;
  os?: string | null;
  authMethod?: string | null;
  mfaUsed?: string | null;
  riskLevel?: string | null;
  /** 0 / 1，不是布尔 */
  hijackSuspected?: number | null;
  loginAt?: string | null;
  lastAccessAt?: string | null;
  absoluteExpireAt?: string | null;
  idleExpireAt?: string | null;
  logoutAt?: string | null;
  /** USER / ADMIN / TIMEOUT / SLO / HIJACK / CONCURRENT */
  logoutReason?: string | null;
  /** ACTIVE / EXPIRED / REVOKED */
  status?: string | null;
}

export interface SessionQuery {
  pageNum?: number;
  pageSize?: number;
  userId?: number;
  principalType?: string;
  status?: string;
  ip?: string;
  riskLevel?: string;
  onlyActive?: boolean;
}

/**
 * 下线原因词表，与后端 {@code SessionPort.REASONS} 一一对应。
 *
 * <p>只用在<b>请求</b>参数上：后端会拒绝词表外的值。响应字段刻意保持宽松的 {@code string}：
 * 该列是 VARCHAR，页面上的中文标签表已对未知值做原样回落，
 * 收紧类型不会提高安全性，只会使数据库中的一次手工修改变成运行时类型不符。</p>
 */
export type LogoutReason =
  | 'USER'
  | 'ADMIN'
  | 'TIMEOUT'
  | 'SLO'
  | 'HIJACK'
  | 'CONCURRENT'
  | 'PASSWORD_CHANGED'
  | 'RP_LOGOUT'
  | 'FORCE_AUTHN'
  | 'TENANT_SWITCH'
  | 'ALERT';

export const sessionApi = {
  mine: () => get<MySessionSummary>('/api/v1/sessions/mine'),
  revokeMine: (sessionId: string) => del<void>(`/api/v1/sessions/mine/${encodeURIComponent(sessionId)}`),
  onlineStats: () => get<OnlineStats>('/api/v1/sessions/online-stats', undefined, { silent: true }),
  page: (query: SessionQuery) => get<PageResult<SessionRecord>>('/api/v1/sessions', query, { silent: true }),
  revoke: (sessionId: string, reason?: LogoutReason, singleLogout?: boolean) =>
    del<{ sessionId: string; reason: string; notifiedApps: number }>(
      `/api/v1/sessions/${encodeURIComponent(sessionId)}`,
      undefined,
      // 后端这个 DELETE 带 body，axios 需要走 data 而不是 params
      { data: { reason, singleLogout } },
    ),
  slo: (sessionId: string) =>
    post<unknown>(`/api/v1/sessions/${encodeURIComponent(sessionId)}/slo`, undefined, {
      params: { reason: 'SLO' },
    }),
};
