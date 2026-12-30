import { useCallback, useEffect, useState, type CSSProperties } from 'react';
import { InputNumber, Select } from 'antd';
import { ApiError, ErrorCode, reasonOf } from '@/api/client';
import { Hint } from '@/components/ui';

/**
 * 下拉选项源的统一取数与降级口径，所有「把手填 ID 换成下拉」的控件均使用它。
 *
 * <p><b>只有 403 才退回手填。</b>403 是一个稳定的事实：当前账号确实没有该查询权限。
 * 此时提供检索不到数据的下拉会阻止管理员完成配置，应退回数字输入并在控件下方说明原因。
 * 网络抖动与后端 5xx 属于另一类：保持下拉不变，在空态中显示原因，重试即可。</p>
 *
 * <p>把两类失败混为一种的后果是管理员在临时故障时被迫猜测 ID。而 ID 猜错不会报错：
 * 配置会关联到一个不存在的对象，界面上无任何异常，直到出事才发现审批派发给了不存在的主体。</p>
 *
 * <p>「清单为空」既不是 403 也不是失败，而是第三种状态：本租户确实没有任何记录。
 * 此时保留下拉、空态显示「没有可选的 X」，不退回手填；退回手填会暗示数据存在但无权限查看。</p>
 */
export interface OptionSource<T> {
  items: T[];
  loading: boolean;
  /** 403：当前账号没有该资源的查询权限，调用方应退回手填并说明原因 */
  denied: boolean;
  /** 非 403 的失败原因。此时保留下拉，把它写进空态 */
  error: string | null;
  /**
   * 重新取数。
   *
   * 没有它，一次瞬时 5xx 就只能靠整页刷新恢复：而列表页上的组织树一刷新，
   * 左栏选中的那个组织也跟着丢了。
   */
  reload: () => void;
}

/**
 * @param load 取数函数。<b>必须是稳定引用</b>（模块级函数，或调用方用 useCallback 包住），
 *   否则每次渲染都会重新发一次请求。各选择器组件内部已经用模块级函数，调用方不需要关心。
 */
export function useOptionSource<T>(load: () => Promise<T[]>): OptionSource<T> {
  const [items, setItems] = useState<T[]>([]);
  const [loading, setLoading] = useState(true);
  const [denied, setDenied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // 手动重试的触发器：effect 的依赖里只有 load（稳定引用），没有它就再也跑不了第二次
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    load()
      .then((list) => {
        if (cancelled) {
          return;
        }
        setItems(list ?? []);
        setDenied(false);
        setError(null);
      })
      .catch((cause: unknown) => {
        if (cancelled) {
          return;
        }
        const forbidden = isForbidden(cause);
        setItems([]);
        setDenied(forbidden);
        setError(forbidden ? null : reasonOf(cause));
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [load, attempt]);

  const reload = useCallback(() => setAttempt((previous) => previous + 1), []);

  return { items, loading, denied, error, reload };
}

/** 后端统一用 HTTP 403 + {@code ErrorCode.FORBIDDEN} 表达「没有该权限」，两处都需识别 */
export function isForbidden(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 403 || error.code === ErrorCode.FORBIDDEN);
}

/** 403 降级时控件下方的说明行。必须指明缺失的权限码，否则管理员无法确定应申请哪项权限 */
export function deniedHint(what: string, permission: string): string {
  return `当前账号没有${what}查询权限（${permission}），请直接填写${what} ID；填错会在保存时被后端拒绝。`;
}

/** 下拉空态：加载中 / 失败原因 / 确实没有数据，三种情况都不能显示成同一个「暂无数据」 */
export function notFoundOf(source: OptionSource<unknown>, empty: string, idle = '输入关键字搜索'): string {
  if (source.loading) {
    return '加载中…';
  }
  if (source.error) {
    return `加载失败：${source.error}`;
  }
  return source.items.length === 0 ? empty : idle;
}

/**
 * 403 时的单值降级控件：数字输入 + 一行说明。
 *
 * <p>说明写在控件正下方而不是页面顶部：管理员是在弹窗里发现少了一个下拉的，那时他的视线在表单上。</p>
 */
export function NumberFallback({
  value,
  onChange,
  hint,
  placeholder,
  disabled,
  min = 0,
  style,
}: {
  value?: number | null;
  onChange?: (next: number | undefined) => void;
  hint: string;
  placeholder?: string;
  disabled?: boolean;
  /** 默认 0：租户 ID、应用 ID 这两类把 0 当成「平台级」这一档真实取值 */
  min?: number;
  style?: CSSProperties;
}) {
  return (
    <div>
      <InputNumber
        style={style ?? { width: '100%' }}
        min={min}
        disabled={disabled}
        placeholder={placeholder}
        value={value ?? undefined}
        onChange={(next) => onChange?.(next == null ? undefined : Number(next))}
      />
      <div style={{ marginTop: 4 }}>
        <Hint>{hint}</Hint>
      </div>
    </div>
  );
}

/**
 * tags 模式的分隔符。
 *
 * <p>被替换掉的那些手输框是按 {@code /[,;\s]+/} 切分的（见 {@code RolesPage.toIdList} 与
 * 同文件的 {@code toTokenList}）。tags 控件若只接受逗号与空格，管理员按原有习惯输入分号
 * 就会得到一个 {@code "A;B"} 的词元——后端会将其当作单个编码查询，返回「找不到」而不是「分隔符不对」。</p>
 */
export const TOKEN_SEPARATORS = [',', ';', ' '];

/** 403 时的多值降级控件：tags 输入 + 一行说明。非正整数一律丢掉，见 {@link toNumberIds} */
export function TagsFallback({
  value,
  onChange,
  hint,
  placeholder,
  disabled,
  style,
}: {
  value?: number[];
  onChange?: (next: number[]) => void;
  hint: string;
  placeholder?: string;
  disabled?: boolean;
  style?: CSSProperties;
}) {
  return (
    <div>
      <Select
        mode="tags"
        style={style ?? { width: '100%' }}
        tokenSeparators={TOKEN_SEPARATORS}
        disabled={disabled}
        placeholder={placeholder ?? '输入 ID 后回车，可填多个'}
        value={(value ?? []).map((id) => String(id))}
        onChange={(next: string[]) => onChange?.(toNumberIds(next))}
      />
      <div style={{ marginTop: 4 }}>
        <Hint>{hint}</Hint>
      </div>
    </div>
  );
}

/**
 * 403 时的「词元」降级控件：值是字符串，可以是 ID 也可以是编码。
 *
 * <p>{@code mutuallyExclusive}、{@code allowedRoleCodes}、上游身份源的 {@code defaultRoles}
 * 这几个字段后端两种写法都收。这类字段降级时<b>不能</b>走 {@link TagsFallback}：
 * 它按正整数过滤，{@code AUDITOR} 这样的编码会变成 NaN 被丢掉——
 * 管理员打开编辑弹窗，原来填好的编码就地消失，再保存一次就把约束清空了。</p>
 */
export function StringTagsFallback({
  value,
  onChange,
  hint,
  placeholder,
  disabled,
  style,
}: {
  value?: string[];
  onChange?: (next: string[]) => void;
  hint: string;
  placeholder?: string;
  disabled?: boolean;
  style?: CSSProperties;
}) {
  return (
    <div>
      <Select
        mode="tags"
        style={style ?? { width: '100%' }}
        tokenSeparators={TOKEN_SEPARATORS}
        disabled={disabled}
        placeholder={placeholder ?? '输入后回车，可填多个'}
        value={value ?? []}
        onChange={(next: string[]) => onChange?.(next.map((token) => token.trim()).filter((token) => token !== ''))}
      />
      <div style={{ marginTop: 4 }}>
        <Hint>{hint}</Hint>
      </div>
    </div>
  );
}

/** 手输的 tag 什么都能打进来，非正整数一律丢掉：留下来只会在保存时被后端拒，报错还指不到具体是哪个 */
export function toNumberIds(raw: string[]): number[] {
  return raw
    .map((item) => Number(item.trim()))
    .filter((id) => Number.isFinite(id) && id > 0);
}

/** 后端分页清单 → 选项。查不到名字时回落成裸 ID，不留空白项让管理员猜 */
export function toOptions<T>(
  items: T[],
  idOf: (item: T) => number,
  labelOf: (item: T) => string | undefined,
): { label: string; value: number }[] {
  return items.map((item) => ({ value: idOf(item), label: labelOf(item) ?? `#${idOf(item)}` }));
}

/**
 * 逗号分隔字符串 → 词元。
 *
 * <p>有一批字段（{@code allowedAppIds}、{@code inheritRoleIds}、{@code allowedRoleCodes}…）
 * 在库中即一列 CSV。把它们换成下拉时必须原样进出字符串：一旦表单值变成数组，
 * 提交报文随之改变，后端该列会收到 {@code [1,2]} 的 toString 或直接反序列化失败。</p>
 */
export function splitCsv(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    return raw.map((item) => String(item).trim()).filter((item) => item !== '');
  }
  if (raw == null) {
    return [];
  }
  return String(raw)
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item !== '');
}

/** 词元 → 逗号分隔字符串。空数组必须转为空串而不是 {@code undefined}，否则该列无法清空 */
export function joinCsv(tokens: (string | number)[]): string {
  return tokens.map((token) => String(token).trim()).filter((token) => token !== '').join(',');
}
