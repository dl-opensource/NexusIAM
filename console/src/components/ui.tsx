import type { CSSProperties, ReactNode } from 'react';
import { useLayoutEffect, useRef, useState } from 'react';
import { App as AntdApp, Button, Dropdown, Popconfirm, Progress, Space, Statistic, Tag, Tooltip, Typography, theme as antdTheme } from 'antd';
import type { TagProps } from 'antd';
import { CheckOutlined, CopyOutlined, DownOutlined, ReloadOutlined } from '@ant-design/icons';
import { toastError, toastSuccess } from '@/store/feedback';
import { readableInk } from '@/theme/tokens';

/**
 * 页面内分块容器：一条边框 + 一个浅灰标题栏。
 *
 * 与 Card 的区别是刻意去掉投影与圆角，多个分块竖排时视觉上是一组表格而非多张卡片。
 */
export function SectionPanel({
  id,
  title,
  description,
  extra,
  children,
  bodyStyle,
}: {
  /** 锚点落点。长表单页靠它做分节跳转，不给就只是一个普通区块 */
  id?: string;
  title?: ReactNode;
  description?: ReactNode;
  extra?: ReactNode;
  children?: ReactNode;
  bodyStyle?: CSSProperties;
}) {
  return (
    <section className="nx-section" id={id}>
      {title || extra ? (
        <div className="nx-section-head">
          <div style={{ minWidth: 0 }}>
            <span className="nx-section-title">{title}</span>
            {description ? (
              <div style={{ marginTop: 2, color: 'var(--nx-muted)', fontSize: 12, fontWeight: 400 }}>
                {description}
              </div>
            ) : null}
          </div>
          {extra ? <div style={{ display: 'flex', gap: 8, flexShrink: 0 }}>{extra}</div> : null}
        </div>
      ) : null}
      <div className="nx-section-body" style={bodyStyle}>
        {children}
      </div>
    </section>
  );
}

/** 筛选条件与批量操作所在的一行，右侧用 spacer 顶开。 */
export function Toolbar({ children, style }: { children: ReactNode; style?: CSSProperties }) {
  return (
    <div className="nx-toolbar" style={style}>
      {children}
    </div>
  );
}

/**
 * 状态标签。
 *
 * 全站黑白，但状态色是功能不是装饰：绿色=可用、红色=已禁用/失败、橙色=待处理，
 * 去掉颜色后运维人员无法在长表格中快速分辨账号状态。
 */
const STATUS_PRESET: Record<string, { text: string; color: string }> = {
  ACTIVE: { text: '活跃', color: 'success' },
  ENABLED: { text: '启用', color: 'success' },
  SUCCESS: { text: '成功', color: 'success' },
  SUCCEEDED: { text: '成功', color: 'success' },
  COMPLETED: { text: '已完成', color: 'success' },
  PUBLISHED: { text: '已发布', color: 'success' },
  APPROVED: { text: '已通过', color: 'success' },
  GRANTED: { text: '已授予', color: 'success' },
  VERIFIED: { text: '已验证', color: 'success' },
  ALLOW: { text: '允许', color: 'success' },
  PERMIT: { text: '允许', color: 'success' },
  NORMAL: { text: '正常', color: 'success' },
  ONLINE: { text: '在线', color: 'success' },
  RUNNING: { text: '执行中', color: 'processing' },
  PENDING: { text: '待处理', color: 'warning' },
  PROCESSING: { text: '处理中', color: 'processing' },
  WAITING: { text: '等待中', color: 'warning' },
  DRAFT: { text: '草稿', color: 'default' },
  REVIEW: { text: '审查中', color: 'warning' },
  PARTIAL_SUCCESS: { text: '部分成功', color: 'warning' },
  DEGRADED: { text: '降级', color: 'warning' },
  MEDIUM: { text: '中风险', color: 'warning' },
  SUSPENDED: { text: '已挂起', color: 'warning' },
  PENDING_ACTIVATION: { text: '待激活', color: 'warning' },
  EXPIRING: { text: '即将过期', color: 'warning' },
  DISABLED: { text: '已停用', color: 'default' },
  INACTIVE: { text: '未启用', color: 'default' },
  OFFLINE: { text: '离线', color: 'default' },
  REVOKED: { text: '已撤销', color: 'default' },
  EXPIRED: { text: '已过期', color: 'default' },
  REJECTED: { text: '已拒绝', color: 'default' },
  CANCELLED: { text: '已取消', color: 'default' },
  WITHDRAWN: { text: '已撤回', color: 'default' },
  OFFBOARDED: { text: '已离职', color: 'default' },
  ARCHIVED: { text: '已归档', color: 'default' },
  DENY: { text: '拒绝', color: 'error' },
  FAILED: { text: '失败', color: 'error' },
  ERROR: { text: '错误', color: 'error' },
  HIGH: { text: '高风险', color: 'error' },
  CRITICAL: { text: '严重', color: 'error' },
  LOCKED: { text: '已锁定', color: 'error' },
  DELETED: { text: '已删除', color: 'error' },
  ANOMALY: { text: '异常', color: 'error' },
  LOW: { text: '低风险', color: 'success' },
};

/** 真的在推进中的状态：只有这几个配呼吸点，静态状态配呼吸会误导成「还在跑」。 */
const LIVE_STATUS = new Set(['RUNNING', 'PROCESSING']);

/**
 * antd 语义色 → 本站语义前景变量。
 *
 * <p>Tag 的预设文字取色板第 7 档、底色取第 1 档，这一对对比度只有 2.2:1（金色更低到 1.8:1）。
 * 底色留给 antd，预设换掉时标签跟着换；文字改走 --nx-* ——
 * 那几个变量在 global.css 里按 4.5:1 定档，预设模式下由 presetRootVars 用 readableInk 重算，
 * 于是无论哪套预设、明暗哪一档，状态字都读得清。</p>
 */
const STATUS_INK: Record<string, string> = {
  success: 'var(--nx-success)',
  warning: 'var(--nx-warn)',
  error: 'var(--nx-danger)',
  processing: 'var(--nx-info)',
  default: 'var(--nx-text)',
};

/** antd 的色相名与语义名混用：green 即 success，gold/orange 都是 warning。统一到语义档。 */
const HUE_TONE: Record<string, string> = {
  green: 'success',
  blue: 'processing',
  gold: 'warning',
  orange: 'warning',
  red: 'error',
};

/**
 * 语义色标签的通用外壳，文字使用 STATUS_INK 而不是 antd 的色板前景。
 *
 * <p>凡是用颜色表达「好 / 注意 / 坏」的标签均使用这里，StatusTag 是它在状态码上的特化。
 * 底色与描边留给 antd，更换预设时标签随之变化。</p>
 *
 * <p>不用一条 CSS 规则覆盖全站：antd 6 的标签状态选择器是
 * .ant-tag.ant-tag-success:not(.ant-tag-disabled).ant-tag-outlined，特异性 (0,5,0)，
 * 手写规则要胜出只能提高特异性或加 !important，而后者会连禁用态一起覆盖。</p>
 */
export function ToneTag({
  tone = 'default',
  style,
  ...rest
}: Omit<TagProps, 'color'> & {
  /** 语义名（success/warning/error/processing/default）或 antd 色相名（green/red/…） */
  tone?: string;
}) {
  const semantic = HUE_TONE[tone] ?? tone;
  return (
    <Tag
      {...rest}
      color={tone}
      style={{ marginInlineEnd: 0, color: STATUS_INK[semantic] ?? 'var(--nx-text)', ...style }}
    />
  );
}

export function StatusTag({
  value,
  map,
  fallback = '-',
}: {
  value?: string | null;
  /** 覆盖或补充内置映射，key 为后端原样状态码 */
  map?: Record<string, { text: string; color?: string }>;
  fallback?: string;
}) {
  if (value == null || value === '') {
    return <span className="nx-faint">{fallback}</span>;
  }
  const key = String(value).toUpperCase();
  const preset = STATUS_PRESET[key];
  const override = map?.[key] ?? map?.[value];
  const text = override?.text ?? preset?.text ?? value;
  const color = override?.color ?? preset?.color ?? 'default';
  /*
   * 文字前加一个同色圆点。长表格中一屏几十行状态，读字比辨色慢一个量级；
   * 圆点使异常项数量可直接计数，无需逐行读取状态文本。
   * 颜色仍由 antd 的 Tag 语义色决定，圆点用 currentColor 自动跟随，明暗与预设都不用另配。
   */
  return (
    <ToneTag tone={color} style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
      <span className={LIVE_STATUS.has(key) ? 'nx-dot nx-dot--live' : 'nx-dot'} aria-hidden="true" />
      {text}
    </ToneTag>
  );
}

/**
 * HTTP 方法标签。
 *
 * 开放 API 的文档页与接口配置页都要在一行里区分读写语义：GET 与 DELETE 在列表里长得一模一样，
 * 按颜色识别快于逐行读取文本。颜色仅用于状态区分，其余部分保持中性色。
 */
const METHOD_HUE: Record<string, 'green' | 'blue' | 'gold' | 'orange' | 'red'> = {
  GET: 'green',
  POST: 'blue',
  PUT: 'gold',
  PATCH: 'orange',
  DELETE: 'red',
};

export function MethodTag({ method }: { method?: string | null }) {
  const { token } = antdTheme.useToken();
  if (method == null || method === '') {
    return <span className="nx-faint">-</span>;
  }
  const upper = method.toUpperCase();
  const hue = METHOD_HUE[upper];
  return (
    <Tag
      color={hue ?? 'default'}
      className="nx-mono"
      // 与 StatusTag 同一个理由：预设文字压在同色系浅底上只有 2:1，方法名要能扫得出来
      style={{ marginInlineEnd: 0, color: hue ? readableInk(token[`${hue}7`], token[`${hue}1`]) : undefined }}
    >
      {upper}
    </Tag>
  );
}

/** 键值对列表，用于详情抽屉与只读展示。 */
export function KeyValue({
  items,
  columns = 2,
}: {
  items: { label: ReactNode; value?: ReactNode }[];
  columns?: 1 | 2 | 3;
}) {
  return (
    <dl
      style={{
        display: 'grid',
        gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))`,
        gap: '10px 24px',
        margin: 0,
      }}
    >
      {items.map((item, index) => (
        <div key={index} style={{ minWidth: 0 }}>
          <dt style={{ color: 'var(--nx-muted)', fontSize: 12, marginBottom: 2 }}>{item.label}</dt>
          <dd style={{ margin: 0, fontSize: 13, wordBreak: 'break-all' }}>
            {item.value == null || item.value === '' ? <span className="nx-faint">-</span> : item.value}
          </dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * 只读 JSON 展示，策略文本、同步配置、审计 payload 都用它。
 *
 * <p>提供复制按钮：这些内容通常需粘贴到其他工具中比对，
 * 而在一个 maxHeight 320 的滚动框里手动全选，选到的常常只有可见的那几行。</p>
 */
export function JsonBlock({ value, maxHeight = 320 }: { value: unknown; maxHeight?: number }) {
  const text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  const [copied, setCopied] = useState(false);
  const body = text ?? '';

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(body);
      setCopied(true);
      toastSuccess('已复制到剪贴板');
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // 非 HTTPS 或用户拒了剪贴板权限：说清楚原因，别静默失败让人以为复制成功了
      toastError('浏览器拒绝了剪贴板访问，请手动选择复制');
    }
  };

  return (
    <div style={{ position: 'relative' }}>
      <pre
        className="nx-mono"
        style={{
          margin: 0,
          padding: 12,
          paddingRight: 40,
          background: 'var(--nx-fill)',
          border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
          borderRadius: 'var(--nx-radius-sm, 2px)',
          fontSize: 12,
          lineHeight: 1.6,
          maxHeight,
          overflow: 'auto',
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-all',
        }}
      >
        {body}
      </pre>
      {body ? (
        <Button
          type="text"
          size="small"
          icon={copied ? <CheckOutlined /> : <CopyOutlined />}
          onClick={copy}
          aria-label="复制内容"
          title="复制内容"
          style={{ position: 'absolute', top: 6, right: 6, color: copied ? 'var(--nx-success)' : undefined }}
        />
      ) : null}
    </div>
  );
}

/**
 * 二次确认的破坏性操作按钮。
 *
 * 撤销授权、吊销密钥、终止会话这类操作不可逆，统一走 Popconfirm；
 * 提交期间的 loading 由组件自己持有，避免每个页面重复写一遍 useState。
 */
export function ConfirmAction({
  title,
  description,
  onConfirm,
  children,
  danger = true,
  size = 'small',
  type = 'link',
  disabled,
  okText = '确定',
  ariaLabel,
}: {
  title: ReactNode;
  description?: ReactNode;
  onConfirm: () => Promise<unknown> | void;
  children: ReactNode;
  danger?: boolean;
  size?: 'small' | 'medium';
  type?: 'link' | 'text' | 'default';
  disabled?: boolean;
  okText?: string;
  /** 只放图标的确认按钮要给读屏名字，否则这个按钮在辅设里是空的 */
  ariaLabel?: string;
}) {
  const [busy, setBusy] = useState(false);

  const run = async () => {
    setBusy(true);
    try {
      await onConfirm();
    } catch {
      // 拦截器已弹出错误提示。异常必须在这里收掉：antd 的 ActionButton 在 onConfirm reject 时
      // 会把它原样 Promise.reject 出去（_util/ActionButton.js:62），成了一条无人处理的 rejection
    } finally {
      setBusy(false);
    }
  };

  return (
    <Popconfirm
      title={title}
      description={description}
      okText={okText}
      cancelText="取消"
      okButtonProps={{ danger, loading: busy }}
      disabled={disabled}
      onConfirm={run}
    >
      <Button type={type} size={size} danger={danger} disabled={disabled} loading={busy} aria-label={ariaLabel} title={ariaLabel}>
        {children}
      </Button>
    </Popconfirm>
  );
}

export interface RowActionItem {
  key: string;
  label: ReactNode;
  onSelect: () => Promise<unknown> | void;
  danger?: boolean;
  disabled?: boolean;
  loading?: boolean;
  confirm?: { title: ReactNode; description?: ReactNode; okText?: string };
}

/**
 * 一行表格的操作区：前几个平铺，其余收进「更多」。
 *
 * <p>操作列是 {@code fixed: 'right'}，宽度会整块占用表格视口。用户页有 9 个操作，
 * 平铺后为 456px，在 833px 窗口里表格视口只剩 471px，该列会遮住全部数据列，
 * 横向滚动条也无法恢复（固定列不随之滚动）。因此平铺数必须有上限。</p>
 *
 * <p>收进菜单的确认项改用 {@code modal.confirm} 而不是 Popconfirm：Dropdown 点击后即关闭，
 * 挂在菜单项上的 Popconfirm 会随之卸载，气泡在显示前即被移除。</p>
 */
export function RowActions({ items, max = 4 }: { items: RowActionItem[]; max?: number }) {
  const { modal } = AntdApp.useApp();
  const overflow = items.length > max;
  const inline = overflow ? items.slice(0, Math.max(1, max - 1)) : items;
  const rest = overflow ? items.slice(inline.length) : [];

  const confirmed = (item: RowActionItem) => {
    if (!item.confirm) {
      void item.onSelect();
      return;
    }
    modal.confirm({
      title: item.confirm.title,
      content: item.confirm.description,
      okText: item.confirm.okText ?? '确定',
      cancelText: '取消',
      okButtonProps: { danger: item.danger !== false },
      onOk: () => item.onSelect(),
    });
  };

  return (
    <Space size={2}>
      {inline.map((item) =>
        item.confirm ? (
          <ConfirmAction
            key={item.key}
            title={item.confirm.title}
            description={item.confirm.description}
            okText={item.confirm.okText}
            danger={item.danger !== false}
            disabled={item.disabled}
            onConfirm={item.onSelect}
          >
            {item.label}
          </ConfirmAction>
        ) : (
          <Button
            key={item.key}
            type="link"
            size="small"
            danger={item.danger}
            disabled={item.disabled}
            loading={item.loading}
            onClick={() => void item.onSelect()}
          >
            {item.label}
          </Button>
        ),
      )}
      {rest.length > 0 ? (
        <Dropdown
          trigger={['click']}
          menu={{
            items: rest.map((item) => ({
              key: item.key,
              label: item.label,
              danger: item.danger,
              disabled: item.disabled || item.loading,
            })),
            onClick: ({ key }) => {
              const item = rest.find((candidate) => candidate.key === key);
              if (item) {
                confirmed(item);
              }
            },
          }}
        >
          <Button
            type="link"
            size="small"
            loading={rest.some((item) => item.loading)}
            aria-label="更多操作"
          >
            更多 <DownOutlined style={{ fontSize: 10 }} />
          </Button>
        </Dropdown>
      ) : null}
    </Space>
  );
}

/**
 * 操作列该给多宽：按本页各行实际渲染出的按钮数取最大值。
 *
 * <p>挂起/启用这类互斥操作按 visible 过滤后每行只剩一个，按配置总数算会白留一大截。</p>
 */
export function rowActionsWidth(perRowCounts: number[], max = 4): number {
  const widest = perRowCounts.reduce((peak, count) => Math.max(peak, Math.min(count, max)), 0);
  return 24 + widest * 56;
}

/** 表格里的次要说明文字，13px 灰色。 */
export function Hint({ children, style }: { children: ReactNode; style?: CSSProperties }) {
  return (
    <Typography.Text type="secondary" style={{ fontSize: 12, ...style }}>
      {children}
    </Typography.Text>
  );
}

/**
 * 编码列表：角色、权限点、用户组、Agent 作用域都用它。
 *
 * 超过 max 条折叠成 +N，否则一个绑了几十个权限的角色会把整行撑到半屏高，
 * 长表格里就再也看不出行的边界了。
 */
export function TagList({ values, max }: { values?: string[] | null; max?: number }) {
  const list = values ?? [];
  if (list.length === 0) {
    return <span className="nx-faint">-</span>;
  }
  const shown = max == null ? list : list.slice(0, max);
  const rest = list.length - shown.length;
  return (
    <Space size={4} wrap>
      {shown.map((value) => (
        <Tag key={value} style={{ marginInlineEnd: 0 }} className="nx-mono">
          {value}
        </Tag>
      ))}
      {rest > 0 ? <Tag style={{ marginInlineEnd: 0 }}>+{rest}</Tag> : null}
    </Space>
  );
}

/**
 * 0-1 比值：数字 + 一条等比条。
 *
 * <p>置信度、占比这类字段在一屏几十行里靠数字比大小很慢 —— 0.62 与 0.26 得先读出两位数，
 * 条长可以直接扫。数字保留且排在前面：条只给量级，要看确切值时不用去猜刻度。</p>
 *
 * <p>null 与 0 是两回事：前者是「没算出来」，出破折号且不画条；后者是「确实是零」，画一条空槽。
 * 把 null 画成空槽会让人以为算过了、只是占比为零。</p>
 *
 * <p>刻意不收阈值参数。达标与否的真源在服务端（如 BaselineVO.usable 按
 * UebaConstants.USABLE_CONFIDENCE 判定），调用方把那个结论换成 tone 传进来；
 * 在这里再写一遍阈值，服务端调了阈值前端就会静默给出相反的结论。</p>
 */
export function RatioBar({
  value,
  digits = 1,
  tone,
  width = 40,
  extra,
}: {
  value?: number | null;
  digits?: number;
  /** 由服务端的达标结论换算而来；不传则用主色，只表达量级不表达好坏 */
  tone?: 'success' | 'warning' | 'danger';
  width?: number;
  extra?: ReactNode;
}) {
  if (value == null || !Number.isFinite(value)) {
    return <span className="nx-faint">-</span>;
  }
  const stroke =
    tone === 'success'
      ? 'var(--nx-success)'
      : tone === 'warning'
        ? 'var(--nx-warn)'
        : tone === 'danger'
          ? 'var(--nx-danger)'
          : 'var(--nx-primary, var(--nx-black))';
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
      <span
        style={{
          fontSize: 12,
          fontVariantNumeric: 'tabular-nums',
          minWidth: 42,
          textAlign: 'right',
          flexShrink: 0,
        }}
      >
        {(value * 100).toFixed(digits)}%
      </span>
      <Progress
        percent={Math.min(100, Math.max(0, value * 100))}
        showInfo={false}
        size={{ height: 4 }}
        strokeColor={stroke}
        railColor="var(--nx-line)"
        style={{ width, margin: 0, flexShrink: 0, lineHeight: 1 }}
      />
      {extra}
    </div>
  );
}

export interface CompositionSegment {
  label: string;
  value?: number | null;
  /** 直接给颜色而不是语义 tone：构成图的段数由业务决定，语义色只有四种，不够分 */
  color: string;
}

/**
 * 一次处理的构成：一条按占比分段的横条 + 前几段的直接标注。
 *
 * <p>同步任务这类「新建 / 更新 / 停用 / 删除 / 跳过」原本各占一列数字。一屏二十行要读一百个数，
 * 而人真正想知道的是形状 —— 这次是 mostly 新建，还是大半都跳过了。条长给形状，标注给量级，
 * 悬浮给全部确切值，明细抽屉里那六行数字一个都没少。</p>
 *
 * <p>全 null 与全 0 是两回事：前者「还没跑出来」出破折号，后者「跑了但一条都没动」画一条空槽。
 * 把 null 画成空槽会让人以为跑过了。</p>
 *
 * <p>横条带 role="img" 与完整 aria-label，下面那行缩写标成 aria-hidden：读屏拿到的是全量，
 * 而不是「前三段 + 一个加号」。颜色也不是唯一通道 —— 标注里带着段名。</p>
 */
export function CompositionBar({ segments }: { segments: CompositionSegment[] }) {
  const known = segments.filter((item) => item.value != null && Number.isFinite(item.value));
  if (known.length === 0) {
    return <span className="nx-faint">-</span>;
  }
  const sum = known.reduce((total, item) => total + (item.value as number), 0);
  const shown = known.filter((item) => (item.value as number) > 0);
  const full = known.map((item) => `${item.label} ${item.value}`).join('，');
  return (
    <Tooltip title={full}>
      <div style={{ minWidth: 0 }}>
        <div
          role="img"
          aria-label={full}
          style={{
            display: 'flex',
            height: 6,
            borderRadius: 999,
            overflow: 'hidden',
            background: 'var(--nx-line)',
          }}
        >
          {sum > 0
            ? shown.map((item) => (
                <span
                  key={item.label}
                  style={{ width: `${((item.value as number) / sum) * 100}%`, background: item.color }}
                />
              ))
            : null}
        </div>
        <div
          aria-hidden
          style={{
            marginTop: 4,
            fontSize: 11,
            color: 'var(--nx-muted)',
            whiteSpace: 'nowrap',
            overflow: 'hidden',
            textOverflow: 'ellipsis',
          }}
        >
          {sum === 0
            ? '全部为 0'
            : `${shown.slice(0, 3).map((item) => `${item.label} ${item.value}`).join(' · ')}${
                shown.length > 3 ? ` +${shown.length - 3}` : ''
              }`}
        </div>
      </div>
    </Tooltip>
  );
}

export interface MetricItem {
  label: ReactNode;
  /** null / undefined 表示取不到（无权限或接口失败），渲染成破折号而不是 0 */
  value?: number | string | null;
  /** 计数大于 0 时需要引起注意，如高风险会话、待审批 */
  tone?: 'danger' | 'warning';
  /**
   * 0-1 比值：给出时在数字下方补一条等比条。
   *
   * <p>成功率、误报率这类指标本质是「满不满」，一排纯数字里读不出程度；
   * 条长用于表达量级，确切值由上方数字给出。null 不画条 —— 没算出来与算出来是零不同。</p>
   */
  ratio?: number | null;
  hint?: ReactNode;
}

/**
 * 指标网格：概览、审计态势、合规报表都用它。
 *
 * <p>基线（mono）下容器只画上/左边框，格子各自画右/下边框，外框的右、下两条正好由最后一列
 * 与最后一行提供，既不会叠成 2px，网格换行时也不会露出缺口。</p>
 *
 * <p>预设模式下由 presets.css 把同一套 DOM 升级成卡片阵列（各自完整描边 + 圆角 + 投影 + 悬停微升）。
 * 刻意用类名切换而不是在这里判预设：组件不该知道当前是哪套预设，否则每加一套都要改一遍组件。
 * 边框与留白也放在样式表里而不是行内 style —— 行内值会让质感层不得不堆 !important。</p>
 *
 * <p>数字交给 antd Statistic 排版：它自带千分位分组，「12480 个用户」和「12,480 个用户」
 * 在需要快速读出量级的场景下差异显著。取不到的值仍走 valueRender 原样出破折号，
 * 不会被格式化成 0。</p>
 *
 * <p>列数不用 {@code auto-fit} 一路铺到底：6 个指标在放得下 4 列的宽度上会排成 4+2，
 * 末行右边空两格，紧跟着的资源计数又排成 4+1，整页看着像没排完。这里在放得下的列数里
 * 挑「末行最满」的那一档，同样满时取列多的，于是 6 个指标排成 3+3。</p>
 */
export function MetricGrid({ items, minWidth = 150 }: { items: MetricItem[]; minWidth?: number }) {
  const holder = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);

  useLayoutEffect(() => {
    const node = holder.current;
    if (!node) {
      return;
    }
    const observer = new ResizeObserver((entries) => setWidth(Math.round(entries[0].contentRect.width)));
    observer.observe(node);
    setWidth(node.clientWidth);
    return () => observer.disconnect();
  }, []);

  const fits = width > 0 ? Math.max(1, Math.floor(width / minWidth)) : 0;
  const columns = balancedColumns(items.length, fits);

  return (
    <div
      ref={holder}
      className="nx-metric-grid"
      style={{
        display: 'grid',
        gridTemplateColumns: columns > 0 ? `repeat(${columns}, minmax(0, 1fr))` : `repeat(auto-fit, minmax(${minWidth}px, 1fr))`,
      }}
    >
      {items.map((item, index) => (
        <div key={index} className="nx-metric-cell">
          <Statistic
            title={item.label}
            value={item.value == null || item.value === '' ? '—' : item.value}
            valueRender={(node) => <span className="nx-metric-value">{node}</span>}
            styles={{ content: {
              fontSize: 22,
              fontWeight: 600,
              lineHeight: 1.3,
              fontVariantNumeric: 'tabular-nums',
              // 语义色走 CSS 变量：写死浅色值的话，暗色基调下浅字配深底会直接读不出内容
              color:
                item.tone === 'danger'
                  ? 'var(--nx-danger)'
                  : item.tone === 'warning'
                    ? 'var(--nx-warn)'
                    : 'var(--nx-black)',
            } }}
          />
          {item.ratio != null && Number.isFinite(item.ratio) ? (
            <Progress
              percent={Math.min(100, Math.max(0, item.ratio * 100))}
              showInfo={false}
              size={{ height: 3 }}
              strokeColor={
                item.tone === 'danger'
                  ? 'var(--nx-danger)'
                  : item.tone === 'warning'
                    ? 'var(--nx-warn)'
                    : 'var(--nx-primary, var(--nx-black))'
              }
              railColor="var(--nx-line)"
              style={{ margin: '5px 0 3px', lineHeight: 1 }}
            />
          ) : null}
          {item.hint ? <div style={{ marginTop: 2, fontSize: 12, color: 'var(--nx-faint)' }}>{item.hint}</div> : null}
        </div>
      ))}
    </div>
  );
}

/** 放得下 fits 列时，count 个格子排哪一档列数末行最满；同样满时取列多的那一档 */
function balancedColumns(count: number, fits: number): number {
  if (fits <= 0 || count <= 0) {
    return 0;
  }
  const cap = Math.min(fits, count);
  let best = cap;
  let bestScore = -1;
  for (let columns = cap; columns >= 2; columns -= 1) {
    const tail = count % columns;
    const score = (tail === 0 ? 1 : tail / columns) * 100 + columns;
    if (score > bestScore) {
      bestScore = score;
      best = columns;
    }
  }
  return best;
}

/**
 * 统一空态：图标 + 一句结论 + 一句下一步 + 可选动作。
 *
 * <p>「暂无数据」四个字在管理后台里是有歧义的：它可能是真的没数据，也可能是 403、
 * 也可能是接口挂了。三种情况管理员要做的事完全不同，所以这里把结论与原因分开表达，
 * 失败态一律带重试。</p>
 */
export function EmptyState({
  icon,
  title,
  hint,
  error,
  onRetry,
  action,
}: {
  icon?: ReactNode;
  title: ReactNode;
  hint?: ReactNode;
  /** 传入即视为读取失败态：标题让位给原因，并强制出现重试入口 */
  error?: string | null;
  onRetry?: () => void;
  action?: ReactNode;
}) {
  return (
    <div className="nx-empty-state">
      {icon ? <div className="nx-empty-state__icon" aria-hidden="true">{icon}</div> : null}
      <div className="nx-empty-state__title" style={error ? { color: 'var(--nx-danger)' } : undefined}>
        {error ? '数据读取失败' : title}
      </div>
      {error ? <div className="nx-empty-state__hint">{error}</div> : null}
      {!error && hint ? <div className="nx-empty-state__hint">{hint}</div> : null}
      {error && onRetry ? (
        <Button size="small" icon={<ReloadOutlined />} onClick={onRetry} style={{ marginTop: 6 }}>
          重试
        </Button>
      ) : null}
      {!error && action ? <div style={{ marginTop: 6 }}>{action}</div> : null}
    </div>
  );
}

/**
 * 表格骨架：与真实表格同形的占位行。
 *
 * <p>替换「加载中…」文本：单行加载态在数据到达时会让整块区域从一行文字突然撑成
 * 十几行表格，视线被迫重新定位；同形骨架提前占住这段高度。</p>
 */
export function TableSkeleton({ rows = 6, columns = 5 }: { rows?: number; columns?: number }) {
  return (
    <div style={{ padding: '4px 0' }} aria-busy="true" aria-label="正在加载数据">
      <div style={{ display: 'flex', gap: 16, padding: '10px 12px', borderBottom: 'var(--nx-line-width, 1px) solid var(--nx-line)' }}>
        {Array.from({ length: columns }, (_, index) => (
          <span key={index} className="nx-skeleton" style={{ height: 12, flex: 1, opacity: 0.7 }} />
        ))}
      </div>
      {Array.from({ length: rows }, (_, rowIndex) => (
        <div
          key={rowIndex}
          style={{ display: 'flex', gap: 16, padding: '13px 12px', borderBottom: 'var(--nx-line-width, 1px) solid var(--nx-line)' }}
        >
          {Array.from({ length: columns }, (_, index) => (
            <span
              key={index}
              className="nx-skeleton"
              // 宽度错开，避免整片骨架看起来像一张斑马纹图而不是内容
              style={{ height: 12, flex: 1, maxWidth: `${68 + ((rowIndex + index) % 4) * 8}%` }}
            />
          ))}
        </div>
      ))}
    </div>
  );
}
