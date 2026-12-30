import { del, get, post, type PageQuery, type PageResult } from './client';

/** com.nexusiam.notify.impl.entity.InboxMessageEntity */
export interface InboxMessage {
  id: number;
  category?: string;
  title?: string;
  content?: string;
  level?: string;
  linkUrl?: string;
  bizType?: string;
  bizId?: string;
  readFlag?: number;
  readAt?: string;
  createdAt?: string;
}

export interface InboxQuery extends PageQuery {
  category?: string;
  unread?: boolean;
}

export const inboxApi = {
  messages: (query: InboxQuery) =>
    get<PageResult<InboxMessage>>('/api/v1/inbox/messages', query, { silent: true }),
  unreadCount: () => get<{ unread: number }>('/api/v1/inbox/unread-count', undefined, { silent: true }),
  categories: () => get<string[]>('/api/v1/inbox/categories', undefined, { silent: true }),
  markRead: (id: number) => post<void>(`/api/v1/inbox/messages/${id}/read`),
  markAllRead: (category?: string) =>
    post<number>('/api/v1/inbox/read-all', undefined, { params: { category } }),
  remove: (id: number) => del<void>(`/api/v1/inbox/messages/${id}`),
  clearRead: () => del<number>('/api/v1/inbox/read'),
};
