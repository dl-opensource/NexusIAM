import { get, post, type PageQuery, type PageResult } from '@/api/client';

/**
 * 应用级 SCIM 开通（出站推送）的投递台账。
 *
 * <p>字段与后端一致： {@code com.nexusiam.app.provisioning.vo.ProvisioningDeliveryVO}。
 * 刻意<b>没有</b>凭据字段：下游令牌只存在于出站请求头里，台账不回传它。</p>
 */
export interface ProvisioningDelivery {
  id: number;
  appId: number;
  appCode?: string;
  userId: number;
  username?: string;
  /** 触发这次投递的身份事件；手工全量同步为 null */
  eventType?: string;
  /** UPSERT / DEACTIVATE / DELETE */
  operation?: string;
  matchAttribute?: string;
  matchValue?: string;
  requestMethod?: string;
  requestUrl?: string;
  remoteId?: string;
  /** PENDING / SUCCESS / FAILED / DEAD / SKIPPED */
  status?: string;
  attempts?: number;
  responseStatus?: number;
  responseBody?: string;
  errorMessage?: string;
  durationMs?: number;
  nextRetryAt?: string;
  createdAt?: string;
  /** 仅详情接口返回：这次发出去的 SCIM 载荷 */
  requestBody?: string;
}

export interface ProvisioningSyncResult {
  /** 本次入队的用户数 */
  queued: number;
  /** 入队后仍未收敛（PENDING/FAILED）的条数 */
  outstanding: number;
}

export interface ProvisioningProbeResult {
  success: boolean;
  status: number;
  durationMs: number;
  message?: string;
}

export interface ProvisioningQuery extends PageQuery {
  /** PENDING / SUCCESS / FAILED / DEAD / SKIPPED */
  status?: string;
}

const base = (appId: number) => `/api/v1/apps/${appId}/provisioning`;

export const provisioningApi = {
  page(appId: number, query: ProvisioningQuery): Promise<PageResult<ProvisioningDelivery>> {
    return get<PageResult<ProvisioningDelivery>>(`${base(appId)}/deliveries`, query);
  },
  detail(appId: number, deliveryId: number): Promise<ProvisioningDelivery> {
    return get<ProvisioningDelivery>(`${base(appId)}/deliveries/${deliveryId}`);
  },
  /** 人工重推：后端把这条记录改回 PENDING，下一轮调度重新发送 */
  retry(appId: number, deliveryId: number): Promise<void> {
    return post<void>(`${base(appId)}/deliveries/${deliveryId}/retry`);
  },
  /** 全量同步：给本租户每个未删除用户入队一条 UPSERT */
  sync(appId: number): Promise<ProvisioningSyncResult> {
    return post<ProvisioningSyncResult>(`${base(appId)}/sync`);
  },
  /** 连通性自检：只读下游 /Users，不入投递台账 */
  test(appId: number): Promise<ProvisioningProbeResult> {
    return post<ProvisioningProbeResult>(`${base(appId)}/test`);
  },
};
