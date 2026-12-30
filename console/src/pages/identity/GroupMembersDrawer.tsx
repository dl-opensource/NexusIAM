import { useCallback, useEffect, useRef, useState } from 'react';
import { Button, DatePicker, Drawer, Select, type TableColumnsType } from 'antd';
import dayjs, { type Dayjs } from 'dayjs';
import { del, emptyPage, get, post, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { ConfirmAction, Hint, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { formatTime } from '@/utils/format';

export interface GroupSummary {
  id: number;
  name?: string;
  type?: string;
}

interface GroupMember {
  userId: number;
  username?: string;
  displayName?: string;
  email?: string;
  status?: string;
  source?: string;
  expireAt?: string;
  joinedAt?: string;
}

interface UserOption {
  id: number;
  username?: string;
  displayName?: string;
}

const SOURCE_TEXT: Record<string, string> = {
  MANUAL: '手动添加',
  RULE: '规则命中',
  SYNC: '身份源同步',
};

/**
 * 用户组成员管理。
 *
 * 手动添加的成员与规则命中的成员混在同一张表里，但可维护性完全不同：规则成员在下次重算时
 * 会被重新写入，手动移除它只是"看起来生效"。因此只对 MANUAL 来源开放移除，避免管理员
 * 反复删一个删不掉的成员。
 */
export function GroupMembersDrawer({
  group,
  readOnly = false,
  onClose,
}: {
  group: GroupSummary | null;
  /** 没有 group:write 权限时置真，只展示成员不开放增删 */
  readOnly?: boolean;
  onClose: () => void;
}) {
  const [selected, setSelected] = useState<number[]>([]);
  const [expireAt, setExpireAt] = useState<Dayjs | null>(null);
  const [options, setOptions] = useState<UserOption[]>([]);
  const [searching, setSearching] = useState(false);
  const [adding, setAdding] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const table = usePagedTable<GroupMember>(
    async (query) => {
      if (!group) {
        return emptyPage<GroupMember>();
      }
      return get<PageResult<GroupMember>>(`/api/v1/user-groups/${group.id}/members`, query);
    },
    { manual: true },
  );

  useEffect(() => {
    if (group) {
      void table.reload();
    }
    // 只在切换用户组时重新拉取，table.reload 由 useCallback 稳定持有
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [group?.id]);

  const search = useCallback((keyword: string) => {
    if (timer.current) {
      clearTimeout(timer.current);
    }
    if (!keyword.trim()) {
      setOptions([]);
      return;
    }
    setSearching(true);
    timer.current = setTimeout(() => {
      get<PageResult<UserOption>>('/api/v1/users', { keyword, pageNum: 1, pageSize: 20 })
        .then((page) => setOptions(page?.records ?? []))
        .catch(() => setOptions([]))
        .finally(() => setSearching(false));
    }, 300);
  }, []);

  useEffect(() => () => {
    if (timer.current) {
      clearTimeout(timer.current);
    }
  }, []);

  const addMembers = async () => {
    if (!group || selected.length === 0) {
      return;
    }
    setAdding(true);
    try {
      const added = await post<number>(`/api/v1/user-groups/${group.id}/members`, {
        userIds: selected,
        expireAt: expireAt ? expireAt.format('YYYY-MM-DDTHH:mm:ss') : null,
      });
      toastSuccess(`已添加 ${added ?? 0} 名成员`);
      setSelected([]);
      setExpireAt(null);
      await table.reload();
    } catch {
      // 拦截器已提示
    } finally {
      setAdding(false);
    }
  };

  const columns: TableColumnsType<GroupMember> = [
    { title: '登录名', dataIndex: 'username', width: 150 },
    { title: '显示名', dataIndex: 'displayName', width: 140 },
    { title: '邮箱', dataIndex: 'email', width: 200 },
    {
      title: '来源',
      dataIndex: 'source',
      width: 110,
      render: (value) => SOURCE_TEXT[String(value)] ?? String(value ?? '-'),
    },
    {
      title: '到期时间',
      dataIndex: 'expireAt',
      width: 170,
      render: (value) => (value ? formatTime(String(value)) : <span className="nx-faint">长期</span>),
    },
  ];

  if (!readOnly) {
    columns.push({
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 90,
      render: (_: unknown, record: GroupMember) =>
        record.source === 'MANUAL' ? (
          <ConfirmAction
            title="将该成员移出用户组？"
            onConfirm={async () => {
              await del<number>(`/api/v1/user-groups/${group?.id}/members`, undefined, {
                data: { userIds: [record.userId] },
              });
              toastSuccess('已移除');
              await table.reload();
            }}
          >
            移除
          </ConfirmAction>
        ) : (
          <Hint>由{SOURCE_TEXT[record.source ?? ''] ?? '规则'}维护</Hint>
        ),
    });
  }

  return (
    <Drawer
      title={group ? `成员管理 · ${group.name ?? group.id}` : '成员管理'}
      size={760}
      open={group !== null}
      onClose={onClose}
      destroyOnHidden
    >
      {group?.type === 'DYNAMIC' ? (
        <div style={{ marginBottom: 12 }}>
          <Hint>
            这是动态组：标记为「规则命中」的成员由规则重算维护，手动移除后会在下次重算时恢复。要调整请修改组规则。
          </Hint>
        </div>
      ) : null}

      {readOnly ? null : (
        <Toolbar>
          <Select
            mode="multiple"
            allowClear
            showSearch
            filterOption={false}
            loading={searching}
            placeholder="搜索登录名 / 邮箱 / 姓名后选择用户"
            style={{ minWidth: 320, flex: 1 }}
            value={selected}
            onSearch={search}
            onChange={setSelected}
            notFoundContent={searching ? '搜索中…' : '输入关键字搜索'}
            options={options.map((user) => ({
              value: user.id,
              label: user.displayName ? `${user.username}（${user.displayName}）` : user.username,
            }))}
          />
          <DatePicker
            showTime
            format="YYYY-MM-DD HH:mm:ss"
            placeholder="到期时间（可空）"
            value={expireAt}
            onChange={setExpireAt}
            disabledDate={(current) => current.isBefore(dayjs().startOf('day'))}
          />
          <Button type="primary" loading={adding} disabled={selected.length === 0} onClick={() => void addMembers()}>
            添加
          </Button>
        </Toolbar>
      )}

      <DataTable<GroupMember>
        source={table}
        rowKey="userId"
        columns={columns}
      />
    </Drawer>
  );
}
