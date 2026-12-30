import { useLayoutEffect, useMemo, useState } from 'react';
import {
  AutoComplete,
  Button,
  Drawer,
  Form,
  Input,
  Modal,
  Radio,
  Space,
  type TableColumnsType,
} from 'antd';
import { get, post, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { PresetThumb, type ThemeLibraryEntry, type ThemeScope, type ThemeSpec } from '@/components/ThemePresetPicker';
import { ConfirmAction, Hint, StatusTag, Toolbar } from '@/components/ui';
import { useEditorForm } from '@/hooks/useEditorForm';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

/** 主题的主体内容：品牌表单中的各项配色。缺项由后端回落到出厂观感，前端不另建一份默认色板 */
export type ThemeBody = Partial<Omit<ThemeSpec, 'code' | 'name' | 'description' | 'notes'>>;

const SCOPE_MAP: Record<string, { text: string; color?: string }> = {
  PLATFORM: { text: '平台级', color: 'processing' },
  TENANT: { text: '本租户', color: 'default' },
};

const VERSION_STATE_MAP: Record<string, { text: string; color?: string }> = {
  DRAFT: { text: '草稿', color: 'warning' },
  PUBLISHED: { text: '已发布', color: 'success' },
  ARCHIVED: { text: '已归档', color: 'default' },
};

const CODE_RULE = {
  pattern: /^[a-z0-9][a-z0-9-]{1,31}$/,
  message: '只能用小写字母、数字与连字符，长度 2-32',
};

interface SaveFormValues {
  code: string;
  name: string;
  description?: string;
  scope: ThemeScope;
  changeNote?: string;
}

/** GET /api/v1/brand/themes/versions 的一行 */
interface ThemeVersion {
  id: number;
  version?: number;
  state?: string;
  changeNote?: string;
  publishedAt?: string;
  publishedBy?: string;
  createdAt?: string;
  createdBy?: string;
}

export interface ThemeLibraryDrawerProps {
  open: boolean;
  onClose: () => void;
  entries: ThemeLibraryEntry[];
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  /** 品牌表单当前的配色，「存为主题」以其作为主题的主体内容 */
  current: ThemeBody;
  /** 品牌表单还在加载：此时 current 是空的，存下去会得到一套出厂配色的主题 */
  currentLoading?: boolean;
  /** 把一版主题载入品牌表单（不保存、不发布） */
  onLoad: (spec: ThemeSpec) => void;
  /** 主题库发生了变化，请重拉 */
  onChanged: () => void;
}

/**
 * 主题库：管理员自建主题的创作、发布、下架与版本历史。
 *
 * <p><b>没有独立的配色编辑器</b>。主题的身体就是品牌表单里那几项，所以创作流程是
 * 「在品牌页调好配色 → 存为主题 → 发布」，改主题则是「载入 → 在品牌页改 → 再存一次同一个编码」。
 * 另做一套配色表单会得到第二份取色器、第二份校验与第二份预览，三处都要跟着品牌页同步改。</p>
 *
 * <p>只有<b>已发布</b>版会进主题选择器；草稿留在这里，作者可以载入、改、再发。</p>
 */
export function ThemeLibraryDrawer({
  open,
  onClose,
  entries,
  loading,
  error,
  onRetry,
  current,
  currentLoading,
  onLoad,
  onChanged,
}: ThemeLibraryDrawerProps) {
  const { hasPermission, isPlatformAdmin, actingTenant } = useSession();
  const canWrite = hasPermission('brand:write');
  const canPublish = hasPermission('brand:publish');

  const [saveOpen, setSaveOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [historyOf, setHistoryOf] = useState<ThemeLibraryEntry | null>(null);
  const [form, shouldSyncForm] = useEditorForm<SaveFormValues>();

  /**
   * 可选范围。
   *
   * <p>平台管理员<b>未代入租户</b>时数据作用域就是租户 0，「本租户」与「平台级」落的是同一批行，
   * 摆一个二选一等于让他在两个说法里猜。代入某租户之后两者才真的不同，那时才给选。</p>
   */
  const scopes = useMemo<ThemeScope[]>(() => {
    if (!isPlatformAdmin) {
      return ['TENANT'];
    }
    return actingTenant ? ['PLATFORM', 'TENANT'] : ['PLATFORM'];
  }, [isPlatformAdmin, actingTenant]);

  const codeOptions = entries
    .filter((entry) => entry.editable)
    .map((entry) => {
      const spec = entry.draft ?? entry.published;
      return { value: entry.code, label: `${entry.code} · ${spec?.name ?? ''}`, entry };
    });

  /**
   * 每次开合都把表单 store 对齐到本次应该有的值，理由与 {@code CrudPage} 那段一致：
   * destroyOnHidden 之后重开会把弹窗内容推迟一个 commit 再挂载，回填走 initialValues
   * 会被上一次的 store 覆盖。这里 initialValues 恒空、值一律显式写入，结果与挂载时序无关。
   * 关闭时也跑一遍，清掉上次提交失败留下的校验红字。
   */
  useLayoutEffect(() => {
    if (!shouldSyncForm(saveOpen)) {
      return;
    }
    form.resetFields();
    if (saveOpen) {
      form.setFieldsValue({
        code: '',
        name: '',
        description: '',
        // 默认取最窄的范围：两者都可选时先取本租户，避免误发布为全平台可见
        scope: scopes[scopes.length - 1],
        changeNote: '',
      });
    }
    // scopes 故意不入依赖：它随代入租户变化，加入后会在弹窗开启时清除正在填写的内容
  }, [saveOpen, form, shouldSyncForm]);

  const pickExisting = (code: string) => {
    const match = codeOptions.find((option) => option.value === code)?.entry;
    const spec = match?.draft ?? match?.published;
    if (match && spec) {
      form.setFieldsValue({
        name: spec.name,
        description: spec.description ?? '',
        scope: match.scope,
      });
    }
  };

  const save = async () => {
    const valid = await form.validateFields().catch(() => null);
    if (!valid) {
      return;
    }
    setSaving(true);
    try {
      const created = await post<ThemeLibraryEntry>('/api/v1/brand/themes/draft', {
        ...current,
        code: valid.code.trim(),
        name: valid.name.trim(),
        description: valid.description?.trim() || undefined,
        scope: valid.scope,
        changeNote: valid.changeNote?.trim() || undefined,
      });
      toastSuccess(`主题草稿已保存为 v${created?.draftVersion ?? '?'}`);
      setSaveOpen(false);
      onChanged();
    } catch {
      // 拦截器已提示
    } finally {
      setSaving(false);
    }
  };

  const publish = async (entry: ThemeLibraryEntry) => {
    try {
      await post<ThemeLibraryEntry>('/api/v1/brand/themes/publish', {
        code: entry.code,
        scope: entry.scope,
      });
      toastSuccess(`主题「${entry.draft?.name ?? entry.code}」已发布`);
      onChanged();
    } catch {
      // 拦截器已提示
    }
  };

  const unpublish = async (entry: ThemeLibraryEntry) => {
    try {
      await post<void>('/api/v1/brand/themes/unpublish', { code: entry.code, scope: entry.scope });
      toastSuccess('已下架，该主题不再出现在任何用户的选择器中');
      onChanged();
    } catch {
      // 拦截器已提示
    }
  };

  const columns: TableColumnsType<ThemeLibraryEntry> = [
    {
      title: '主题',
      key: 'name',
      width: 220,
      render: (_: unknown, entry: ThemeLibraryEntry) => {
        const spec = entry.published ?? entry.draft;
        return (
          <div>
            <div>{spec?.name ?? entry.code}</div>
            <div className="nx-mono" style={{ fontSize: 11, color: 'var(--nx-muted)' }}>{entry.code}</div>
          </div>
        );
      },
    },
    {
      title: '范围',
      dataIndex: 'scope',
      width: 90,
      render: (value: unknown) => <StatusTag value={String(value ?? '')} map={SCOPE_MAP} />,
    },
    {
      title: '预览',
      key: 'thumb',
      width: 168,
      render: (_: unknown, entry: ThemeLibraryEntry) => {
        const spec = entry.published ?? entry.draft;
        return spec ? <PresetThumb preset={spec} /> : <span className="nx-faint">-</span>;
      },
    },
    {
      title: '线上版',
      dataIndex: 'publishedVersion',
      width: 80,
      render: (value: unknown) => (value == null ? <span className="nx-faint">未发布</span> : `v${value}`),
    },
    {
      title: '草稿',
      dataIndex: 'draftVersion',
      width: 70,
      render: (value: unknown) => (value == null ? <span className="nx-faint">-</span> : `v${value}`),
    },
    {
      title: '发布时间',
      dataIndex: 'publishedAt',
      width: 170,
      render: (value: unknown, entry: ThemeLibraryEntry) => (value
        ? `${formatTime(String(value))}${entry.publishedBy ? ` · ${entry.publishedBy}` : ''}`
        : <span className="nx-faint">-</span>),
    },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 210,
      render: (_: unknown, entry: ThemeLibraryEntry) => {
        const spec = entry.published ?? entry.draft;
        return (
          <Space size={2}>
            <Button
              type="link"
              size="small"
              disabled={!spec}
              onClick={() => {
                if (spec) {
                  onLoad(spec);
                  onClose();
                }
              }}
            >
              载入
            </Button>
            {entry.editable && canPublish && entry.draft ? (
              <ConfirmAction
                title={`发布「${entry.draft.name}」v${entry.draftVersion}？`}
                description={entry.scope === 'PLATFORM'
                  ? '发布后所有租户的品牌配置页均可选择该主题。已应用到某个租户的主题不会自动随之变化，需由该租户重新应用并发布。'
                  : '发布后本租户所有具备品牌修改权限的用户均可选择该主题。'}
                danger={false}
                okText="确认发布"
                onConfirm={() => publish(entry)}
              >
                发布
              </ConfirmAction>
            ) : null}
            {entry.editable && canPublish && entry.published ? (
              <ConfirmAction
                title={`下架「${entry.published.name}」？`}
                description="该主题会立即从所有用户的选择器中移除，草稿保留。已应用过的租户不受影响：主题落库后即为对应的品牌字段，与主题本身不再关联。"
                okText="确认下架"
                onConfirm={() => unpublish(entry)}
              >
                下架
              </ConfirmAction>
            ) : null}
            <Button type="link" size="small" onClick={() => setHistoryOf(entry)}>历史</Button>
          </Space>
        );
      },
    },
  ];

  return (
    <Drawer
      title="主题库"
      size={1040}
      open={open}
      onClose={onClose}
    >
      <Toolbar>
        {canWrite ? (
          <Button type="primary" disabled={currentLoading} onClick={() => setSaveOpen(true)}>把当前配色存为主题</Button>
        ) : null}
        <Button onClick={onRetry} loading={loading}>刷新</Button>
      </Toolbar>
      <div style={{ marginBottom: 12 }}>
        <Hint>
          主题存下来先是草稿，只有发布后才进别人的主题选择器。改一套已有主题：先「载入」到品牌表单，改完再用同一个编码存一次。
        </Hint>
      </div>
      <DataTable<ThemeLibraryEntry>
        rowKey={(entry) => `${entry.scope}:${entry.code}`}
        columns={columns}
        source={{
          records: entries,
          loading,
          pagination: false,
          error,
          onRetry,
        }}
      />

      <Modal
        title="存为主题"
        open={saveOpen}
        onCancel={() => setSaveOpen(false)}
        onOk={() => void save()}
        confirmLoading={saving}
        okText="保存草稿"
        // 保存中不许关掉：关掉之后请求仍在飞，用户会以为没存上而再点一次
        closable={!saving}
        mask={{ closable: !saving }}
        keyboard={!saving}
        destroyOnHidden
      >
        <Hint>
          主题的身体取自品牌表单当前的配色（主色、语义色、明暗、圆角、字体、登录背景）。不含自定义 CSS 与脚本——主题要分发给别的租户，不能带可执行内容。
        </Hint>
        <Form form={form} layout="vertical" style={{ marginTop: 12 }} disabled={saving}>
          <Form.Item
            name="code"
            label="主题编码"
            rules={[{ required: true, message: '请填写主题编码' }, CODE_RULE]}
            tooltip="同一范围内唯一，且不能与内置预设同名。填写已有编码即为该主题保存一个新草稿版本"
          >
            <AutoComplete
              options={codeOptions.map(({ value, label }) => ({ value, label }))}
              onSelect={(value) => pickExisting(String(value))}
              placeholder="acme-night"
              filterOption={(input, option) => String(option?.value ?? '').includes(input.toLowerCase())}
            />
          </Form.Item>
          <Form.Item name="name" label="主题名称" rules={[{ required: true, message: '请填写主题名称' }, { max: 64 }]}>
            <Input placeholder="企业夜间" />
          </Form.Item>
          <Form.Item name="description" label="说明" rules={[{ max: 255 }]}>
            <Input.TextArea rows={2} placeholder="选择该主题的用户会在卡片下方看到这段说明" />
          </Form.Item>
          {scopes.length > 1 ? (
            <Form.Item name="scope" label="可见范围" rules={[{ required: true }]}>
              <Radio.Group
                options={[
                  { label: '平台级（所有租户可见）', value: 'PLATFORM' },
                  { label: `本租户（${actingTenant?.tenantName ?? actingTenant?.tenantCode ?? ''}）`, value: 'TENANT' },
                ]}
              />
            </Form.Item>
          ) : (
            <Form.Item name="scope" hidden rules={[{ required: true }]}>
              <Input />
            </Form.Item>
          )}
          {scopes.length === 1 ? (
            <div style={{ marginBottom: 16 }}>
              <Hint>
                {scopes[0] === 'PLATFORM'
                  ? '当前为平台管理员且未代入任何租户，该主题将发布给所有租户。'
                  : '该主题仅在本租户可见。'}
              </Hint>
            </div>
          ) : null}
          <Form.Item name="changeNote" label="变更说明" rules={[{ max: 512 }]}>
            <Input placeholder="本版本的修改内容" />
          </Form.Item>
        </Form>
      </Modal>

      {historyOf ? (
        <ThemeHistoryModal
          entry={historyOf}
          canPublish={canPublish && historyOf.editable}
          onClose={() => setHistoryOf(null)}
          onChanged={onChanged}
        />
      ) : null}
    </Drawer>
  );
}

/**
 * 一套主题的版本历史与回滚。
 *
 * <p>按 entry 挂载而不是常驻：{@code usePagedTable} 的 query 只在初始化时取一次，
 * 常驻就得自己写 effect 跟着 entry 换 query，而那正是该 hook 注释里点名的重复请求陷阱。</p>
 */
function ThemeHistoryModal({
  entry,
  canPublish,
  onClose,
  onChanged,
}: {
  entry: ThemeLibraryEntry;
  canPublish: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const table = usePagedTable<ThemeVersion, { code: string; scope: string }>(
    (query) => get<PageResult<ThemeVersion>>('/api/v1/brand/themes/versions', query),
    { query: { code: entry.code, scope: entry.scope }, pageSize: 10 },
  );

  const rollback = async (version: number) => {
    try {
      await post<ThemeLibraryEntry>('/api/v1/brand/themes/rollback', {
        code: entry.code,
        scope: entry.scope,
        version,
      });
      toastSuccess(`已回滚到 v${version}`);
      await table.reload();
      onChanged();
    } catch {
      // 拦截器已提示
    }
  };

  const columns: TableColumnsType<ThemeVersion> = [
    { title: '版本', dataIndex: 'version', width: 70, render: (value: unknown) => `v${value}` },
    {
      title: '状态',
      dataIndex: 'state',
      width: 90,
      render: (value: unknown) => <StatusTag value={String(value ?? '')} map={VERSION_STATE_MAP} />,
    },
    { title: '变更说明', dataIndex: 'changeNote', render: (value: unknown) => String(value ?? '-') },
    {
      title: '发布时间',
      dataIndex: 'publishedAt',
      width: 170,
      render: (value: unknown) => (value ? formatTime(String(value)) : <span className="nx-faint">-</span>),
    },
    { title: '创建人', dataIndex: 'createdBy', width: 110 },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 90,
      render: (_: unknown, record: ThemeVersion) => (canPublish && record.version != null ? (
        <ConfirmAction
          title={`回滚到 v${record.version}？`}
          description="回滚即把该版本重新发布，该主题在选择器中的取值会立即变为该版本。"
          okText="确认回滚"
          onConfirm={() => rollback(record.version as number)}
        >
          回滚
        </ConfirmAction>
      ) : null),
    },
  ];

  return (
    <Modal
      title={`主题「${entry.draft?.name ?? entry.published?.name ?? entry.code}」的版本历史`}
      open
      onCancel={onClose}
      footer={<Button onClick={onClose}>关闭</Button>}
      width={860}
      destroyOnHidden
    >
      <DataTable<ThemeVersion>
        columns={columns}
        source={{
          records: table.records,
          loading: table.loading,
          pagination: table.pagination,
          error: table.error,
          onRetry: table.reload,
        }}
      />
    </Modal>
  );
}