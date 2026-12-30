import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { InputNumber, Select } from 'antd';
import { ApiError, ErrorCode, get, reasonOf, type PageResult } from '@/api/client';
import { Hint } from '@/components/ui';

/** GET /api/v1/users 的候选行，仅用到识别账号的这三项 */
interface PersonOption {
  id: number;
  username?: string;
  displayName?: string;
}

const NO_USER_READ_HINT = '当前账号没有用户查询权限（user:read），请直接填写用户 ID。';

/** 控件不指定 style 时的默认宽度：表单里撑满栅格列 */
const FULL_WIDTH: CSSProperties = { width: '100%' };

function personLabel(user: PersonOption): string {
  if (user.displayName) {
    return `${user.username ?? user.id}（${user.displayName}）`;
  }
  return user.username ?? `用户 #${user.id}`;
}

/**
 * 搜人打的是 {@code /api/v1/users}，要 {@code user:read}。审批的主力往往是直属主管，
 * 只持 {@code approval:*} 而没有用户查询权限，这时退回数字输入而不是把人卡在配置之外。
 *
 * <p>只有 403 才退回数字输入：网络抖动与后端 5xx 保持下拉不变、在空态中显示原因，
 * 重试即可。把两类失败混成一种，管理员就会在临时故障时被迫去猜用户 ID——
 * 而 ID 猜错的后果是审批派发给不存在的主体，界面上无任何异常。</p>
 *
 * <p>见过的候选人一直攒在 {@code known} 里：多选场景下选完张三再搜李四，
 * 若只保留本次搜索结果，已选中的张三会退化成一个裸数字，管理员就分不清自己到底选了谁。</p>
 */
function usePersonSearch() {
  const [known, setKnown] = useState<Record<number, PersonOption>>({});
  const [resultIds, setResultIds] = useState<number[]>([]);
  const [searching, setSearching] = useState(false);
  const [denied, setDenied] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(
    () => () => {
      if (timer.current) {
        clearTimeout(timer.current);
      }
    },
    [],
  );

  const search = useCallback((keyword: string) => {
    if (timer.current) {
      clearTimeout(timer.current);
    }
    if (!keyword.trim()) {
      setResultIds([]);
      return;
    }
    setSearching(true);
    timer.current = setTimeout(() => {
      get<PageResult<PersonOption>>('/api/v1/users', { keyword, pageNum: 1, pageSize: 20 }, { silent: true })
        .then((page) => {
          const records = page?.records ?? [];
          setKnown((previous) => {
            const merged = { ...previous };
            records.forEach((user) => {
              merged[user.id] = user;
            });
            return merged;
          });
          setResultIds(records.map((user) => user.id));
          setDenied(false);
          setSearchError(null);
        })
        .catch((error) => {
          setResultIds([]);
          const forbidden = error instanceof ApiError && (error.status === 403 || error.code === ErrorCode.FORBIDDEN);
          setDenied(forbidden);
          setSearchError(forbidden ? null : reasonOf(error));
        })
        .finally(() => setSearching(false));
    }, 300);
  }, []);

  /** 搜索结果在前（保持服务端顺序），已选中但不在本次结果里的补在后面。 */
  const optionsOf = useCallback(
    (selected: number[]) => {
      const ids = [...resultIds];
      selected.forEach((id) => {
        if (!ids.includes(id)) {
          ids.push(id);
        }
      });
      return ids.map((id) => {
        const user = known[id];
        // 编辑弹窗带出来的已选人多半从没被搜索过，known 里查不到；直接过滤掉的话控件只剩一个裸数字，
        // 管理员看不出这个数字是谁。补一行说明，搜一下就能把它换成真名字。
        return { value: id, label: user ? personLabel(user) : `用户 #${id}（不在当前搜索结果里）` };
      });
    },
    [known, resultIds],
  );

  const notFoundContent = searching ? '搜索中…' : (searchError ?? '输入关键字搜索');

  return { optionsOf, search, searching, denied, notFoundContent };
}

/** 单个用户。写成受控组件，Form.Item 与工具条都能直接用。 */
export function PersonSelect({
  value,
  onChange,
  placeholder,
  disabled,
  style,
}: {
  value?: number;
  onChange?: (value?: number) => void;
  placeholder?: string;
  disabled?: boolean;
  /** 表单里留空即撑满；放进工具条或顶部过滤器时必须给定宽，否则会把同一行的其他控件挤走 */
  style?: CSSProperties;
}) {
  const { optionsOf, search, searching, denied, notFoundContent } = usePersonSearch();
  const options = useMemo(() => optionsOf(value == null ? [] : [value]), [optionsOf, value]);

  if (denied) {
    return (
      <div style={style ?? FULL_WIDTH}>
        <InputNumber
          style={{ width: '100%' }}
          min={1}
          disabled={disabled}
          placeholder={placeholder ?? '用户 ID'}
          value={value}
          onChange={(next) => onChange?.(next == null ? undefined : Number(next))}
        />
        <div style={{ marginTop: 4 }}>
          <Hint>{NO_USER_READ_HINT}</Hint>
        </div>
      </div>
    );
  }

  return (
    <Select
      showSearch
      allowClear
      filterOption={false}
      loading={searching}
      disabled={disabled}
      style={style ?? FULL_WIDTH}
      placeholder={placeholder ?? '搜索登录名 / 姓名 / 邮箱后选择'}
      value={value}
      onSearch={search}
      onChange={(next) => onChange?.(next == null ? undefined : Number(next))}
      notFoundContent={notFoundContent}
      options={options}
    />
  );
}

/** 多个审批人（USER 节点的审批人、DELEGATE 节点的名义审批人）。 */
export function PersonMultiSelect({
  value,
  onChange,
  placeholder,
  disabled,
  style,
}: {
  value?: number[];
  onChange?: (value: number[]) => void;
  placeholder?: string;
  disabled?: boolean;
  /** 同 {@link PersonSelect} 的 style */
  style?: CSSProperties;
}) {
  const { optionsOf, search, searching, denied, notFoundContent } = usePersonSearch();
  const selected = value ?? [];
  const options = useMemo(() => optionsOf(selected), [optionsOf, value]);

  if (denied) {
    return (
      <div style={style ?? FULL_WIDTH}>
        <Select
          mode="tags"
          style={{ width: '100%' }}
          tokenSeparators={[',', ' ']}
          disabled={disabled}
          placeholder={placeholder ?? '输入用户 ID 后回车，可填多个'}
          value={selected.map((id) => String(id))}
          onChange={(next: string[]) => onChange?.(toIds(next))}
        />
        <div style={{ marginTop: 4 }}>
          <Hint>{NO_USER_READ_HINT}</Hint>
        </div>
      </div>
    );
  }

  return (
    <Select
      mode="multiple"
      showSearch
      allowClear
      filterOption={false}
      loading={searching}
      disabled={disabled}
      style={style ?? FULL_WIDTH}
      placeholder={placeholder ?? '搜索登录名 / 姓名 / 邮箱后选择，可多选'}
      value={selected}
      onSearch={search}
      onChange={(next: number[]) => onChange?.(next.map(Number).filter((id) => Number.isFinite(id) && id > 0))}
      notFoundContent={notFoundContent}
      options={options}
    />
  );
}

/** 手输的 tag 什么都能打进来，非正整数一律丢掉：留下来只会在保存时被后端拒，报错还指不到具体是哪个。 */
function toIds(raw: string[]): number[] {
  return raw
    .map((item) => Number(item.trim()))
    .filter((id) => Number.isFinite(id) && id > 0);
}
