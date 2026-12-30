import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Button, Col, DatePicker, Drawer, Form, Input, Modal, Row, Segmented, Select, Space, Switch } from 'antd';
import type { Dayjs } from 'dayjs';
import { emptyPage, get, post, type PageResult } from '@/api/client';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { DataTable } from '@/components/DataTable';
import { SubjectIdField } from '@/components/SubjectIdField';
import { Hint, StatusTag, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

/** com.nexusiam.authz.vo.AppGrantVO */
interface AppGrantRow {
  id: number;
  appId?: number;
  subjectType?: string;
  subjectId?: number;
  appRole?: string;
  expireAt?: string;
  expired?: boolean;
  platform?: boolean;
  createdBy?: string;
  createdAt?: string;
}

/** com.nexusiam.app.vo.AppListVO 中下拉与列渲染用到的字段 */
interface AppOption {
  id: number;
  code?: string;
  name?: string;
  protocol?: string;
  status?: string;
}

interface GrantForm {
  appId?: number;
  subjectType?: string;
  subjectId?: number;
  appRole?: string;
  expireAt?: Dayjs | null;
}

/** 后端 AppGrantSaveRequest 只接受这四种主体类型，服务账号与 Agent 走「主体角色」页面 */
const SUBJECT_TYPE_OPTIONS = [
  { label: '用户', value: 'USER' },
  { label: '用户组', value: 'GROUP' },
  { label: '角色', value: 'ROLE' },
  { label: '组织', value: 'ORG' },
];

const SUBJECT_TYPE_TEXT: Record<string, string> = {
  USER: '用户',
  GROUP: '用户组',
  ROLE: '角色',
  ORG: '组织',
};

const EXPIRED_OPTIONS = [
  { label: '含已过期', value: 'true' },
  { label: '仅未过期', value: 'false' },
];

interface LookupState {
  mode: 'subject' | 'app';
  subjectType?: string;
  subjectId?: number;
  appId?: number;
}

/**
 * 应用授权：谁能 SSO 到哪个应用，以及在应用内映射成什么角色。
 *
 * 后端只有 POST 与 DELETE，没有 PUT —— 授权是「撤销后重授」的模型，
 * 因此这里不提供 fields（CrudPage 也就不会渲染编辑按钮），新增走自己的 Modal。
 */
export default function AppGrantsPage() {
  const { hasPermission } = useSession();
  const [apps, setApps] = useState<AppOption[]>([]);
  const [creating, setCreating] = useState(false);
  const [lookup, setLookup] = useState<LookupState | null>(null);
  const [saving, setSaving] = useState(false);
  const [form] = Form.useForm<GrantForm>();
  const subjectType = Form.useWatch('subjectType', form);
  // CrudPage 自身持有分页状态，新增授权后只能通过 toolbarExtra 取得的 reload 刷新列表
  const reloadRef = useRef<() => void>(() => {});

  /**
   * 打开弹窗时把表单 store 重置为本次的 initialValues。
   *
   * <p>FormStore 由 Form.useForm() 持有、存在于本组件中，Modal 的 destroyOnHidden 只销毁
   * {@code <Form>} 组件而不销毁 store。重挂载时 rc-field-form 执行的是
   * {@code store = merge(initialValues, store)}，旧 store 会覆盖新 initialValues，
   * 因此「填写一半 → 取消 → 再点新增」会看到上次填写的数据。resetFields() 执行
   * {@code store = merge(initialValues)}，可将其重置，同时清除上次提交失败留下的校验红字。</p>
   *
   * <p>用 useLayoutEffect 而非 useEffect：后者在绘制后才执行，会闪现一帧旧数据。</p>
   */
  useLayoutEffect(() => {
    if (creating) {
      form.resetFields();
    }
  }, [creating, form]);

  useEffect(() => {
    let active = true;
    get<PageResult<AppOption>>('/api/v1/apps', { pageNum: 1, pageSize: 200 })
      .then((page) => {
        if (active) {
          setApps(page?.records ?? []);
        }
      })
      .catch(() => {
        // 拿不到应用列表时下拉退化为手填 ID，不阻断授权管理
      });
    return () => {
      active = false;
    };
  }, []);

  const appOptions = useMemo(
    () => apps.map((app) => ({ label: `${app.name ?? app.code ?? app.id}（${app.code ?? app.id}）`, value: app.id })),
    [apps],
  );
  const appById = useMemo(() => {
    const map = new Map<number, AppOption>();
    apps.forEach((app) => map.set(app.id, app));
    return map;
  }, [apps]);

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setSaving(true);
    try {
      await post<number>('/api/v1/app-grants', {
        appId: values.appId,
        subjectType: values.subjectType,
        subjectId: values.subjectId,
        appRole: values.appRole ?? null,
        expireAt: values.expireAt ? values.expireAt.format('YYYY-MM-DDTHH:mm:ss') : null,
      });
      toastSuccess('授权已生效');
      setCreating(false);
      reloadRef.current();
    } catch {
      // 拦截器已提示失败原因
    } finally {
      setSaving(false);
    }
  };

  const config: CrudConfig<AppGrantRow> = {
    title: '应用授权',
    description: '控制哪些主体可以 SSO 进入哪个应用，并映射应用内角色；改授权即撤销后重新授予',
    api: '/api/v1/app-grants',
    permission: { delete: 'app:revoke' },
    columns: [
      {
        title: '应用',
        dataIndex: 'appId',
        width: 220,
        render: (value) => {
          const app = appById.get(Number(value));
          return app ? `${app.name ?? app.code ?? app.id}（${app.code ?? app.id}）` : `#${String(value ?? '-')}`;
        },
      },
      {
        title: '主体类型',
        dataIndex: 'subjectType',
        width: 110,
        render: (value) => SUBJECT_TYPE_TEXT[String(value ?? '')] ?? String(value ?? '-'),
      },
      { title: '主体 ID', dataIndex: 'subjectId', width: 110, mono: true },
      { title: '应用内角色', dataIndex: 'appRole', width: 150, mono: true },
      {
        title: '到期时间',
        dataIndex: 'expireAt',
        width: 170,
        render: (value) => (value ? formatTime(String(value)) : <span className="nx-faint">长期</span>),
      },
      {
        title: '状态',
        dataIndex: 'expired',
        width: 100,
        render: (value) => <StatusTag value={value ? 'EXPIRED' : 'ACTIVE'} />,
      },
      { title: '授权人', dataIndex: 'createdBy', width: 140 },
      { title: '授权时间', dataIndex: 'createdAt', width: 170, time: true },
    ],
    filters: [
      { name: 'appId', label: '应用', type: 'select', options: appOptions, width: 220 },
      { name: 'subjectType', label: '主体类型', type: 'select', options: SUBJECT_TYPE_OPTIONS, width: 130 },
      { name: 'subjectId', label: '主体 ID', width: 120 },
      { name: 'appRole', label: '应用内角色', width: 140 },
      { name: 'includeExpired', label: '过期范围', type: 'select', options: EXPIRED_OPTIONS, width: 130 },
    ],
    actions: [
      {
        key: 'lookup',
        label: '反查主体',
        run: (record) =>
          setLookup({
            mode: 'subject',
            subjectType: record.subjectType,
            subjectId: record.subjectId,
          }),
      },
    ],
    toolbarExtra: (context) => {
      reloadRef.current = context.reload;
      return (
        <>
          <Button onClick={() => setLookup({ mode: 'subject' })}>授权反查</Button>
          {hasPermission('app:grant') ? (
            <Button type="primary" onClick={() => setCreating(true)}>
              新增授权
            </Button>
          ) : null}
        </>
      );
    },
    detailExtra: (record) => [
      { label: '授权 ID', value: record.id },
      { label: '应用 ID', value: record.appId },
      { label: '平台下发', value: record.platform ? '是' : '否' },
    ],
  };

  return (
    <>
      <CrudPage<AppGrantRow> {...config} />

      <Modal
        title="新增应用授权"
        open={creating}
        onCancel={() => setCreating(false)}
        onOk={() => void submit()}
        confirmLoading={saving}
        okText="授予"
        cancelText="取消"
        width={640}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <div style={{ marginBottom: 12 }}>
          <Hint>同一主体对同一应用重复授予时，后端会更新应用内角色与到期时间，不会产生重复记录。</Hint>
        </div>
        <Form form={form} layout="vertical" initialValues={{ subjectType: 'USER' }}>
          <Row gutter={16}>
            <Col span={24}>
              <Form.Item
                name="appId"
                label="应用"
                rules={[{ required: true, message: '请选择应用' }]}
                tooltip="下拉取自应用管理列表；应用较多时可用关键字过滤"
              >
                <Select
                  showSearch
                  optionFilterProp="label"
                  placeholder={appOptions.length === 0 ? '应用列表加载失败，请稍后重试' : '选择要授权的应用'}
                  options={appOptions}
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                name="subjectType"
                label="主体类型"
                rules={[{ required: true, message: '请选择主体类型' }]}
                tooltip="应用授权只支持用户、用户组、角色与组织；服务账号与 Agent 请在「主体角色」页面授予角色"
              >
                <Select
                  options={SUBJECT_TYPE_OPTIONS}
                  onChange={() => form.setFieldValue('subjectId', undefined)}
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                name="subjectId"
                label="授权主体"
                rules={[{ required: true, message: '请选择授权主体' }]}
                tooltip="按名字搜索对应的用户 / 用户组 / 角色 / 组织；没有对应查询权限时控件会退回手填 ID 并说明缺哪个权限"
              >
                <SubjectIdField subjectType={subjectType} placeholder="选择授权主体" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                name="appRole"
                label="应用内角色"
                tooltip="用于 SAML/CAS 属性释放与 OIDC roles 声明，由目标应用自行解释"
              >
                <Input allowClear placeholder="如 admin / editor" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="expireAt" label="到期时间" tooltip="留空表示长期有效">
                <DatePicker showTime format="YYYY-MM-DD HH:mm:ss" style={{ width: '100%' }} placeholder="长期有效" />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>

      {lookup ? <AppGrantLookupDrawer apps={appOptions} initial={lookup} onClose={() => setLookup(null)} /> : null}
    </>
  );
}

/**
 * 授权反查。
 *
 * 「按主体」走 by-subject，会把用户组、组织与角色的继承授权一并算出来，
 * 与列表页的普通过滤不是一回事 —— 排查"这个人为什么能进这个应用"必须用它。
 */
function AppGrantLookupDrawer({
  apps,
  initial,
  onClose,
}: {
  apps: { label: string; value: number }[];
  initial: LookupState;
  onClose: () => void;
}) {
  const [mode, setMode] = useState<'subject' | 'app'>(initial.mode);
  const [subjectType, setSubjectType] = useState<string | undefined>(initial.subjectType);
  const [subjectId, setSubjectId] = useState<number | null>(initial.subjectId ?? null);
  const [appId, setAppId] = useState<number | undefined>(initial.appId);
  const [includeExpired, setIncludeExpired] = useState(false);

  const table = usePagedTable<AppGrantRow>(
    async (query) => {
      if (mode === 'subject') {
        if (!subjectType || subjectId == null) {
          return emptyPage<AppGrantRow>();
        }
        return get<PageResult<AppGrantRow>>('/api/v1/app-grants/by-subject', {
          ...query,
          subjectType,
          subjectId,
          includeExpired,
        });
      }
      if (appId == null) {
        return emptyPage<AppGrantRow>();
      }
      return get<PageResult<AppGrantRow>>('/api/v1/app-grants/by-app', { ...query, appId });
    },
    { manual: true, pageSize: 10 },
  );

  useEffect(() => {
    void table.reload();
    // 从行操作进来时主体已填好，直接查一次；reload 由 useCallback 稳定持有
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const appLabelById = useMemo(() => {
    const map = new Map<number, string>();
    apps.forEach((app) => map.set(app.value, app.label));
    return map;
  }, [apps]);

  return (
    <Drawer title="授权反查" size={860} open onClose={onClose} destroyOnHidden>
      <Toolbar>
        <Segmented
          value={mode}
          onChange={(value) => setMode(value as 'subject' | 'app')}
          options={[
            { label: '按主体（含继承）', value: 'subject' },
            { label: '按应用', value: 'app' },
          ]}
        />
        {mode === 'subject' ? (
          <>
            <Select
              placeholder="主体类型"
              style={{ width: 130 }}
              options={SUBJECT_TYPE_OPTIONS}
              value={subjectType}
              onChange={(value) => {
                setSubjectType(value);
                setSubjectId(null);
              }}
            />
            <SubjectIdField
              subjectType={subjectType}
              value={subjectId}
              onChange={(value) => setSubjectId(value ?? null)}
              style={{ width: 200 }}
              placeholder="主体"
            />
            <Space size={4}>
              <Hint>含已过期</Hint>
              <Switch size="small" checked={includeExpired} onChange={setIncludeExpired} />
            </Space>
          </>
        ) : (
          <Select
            showSearch
            optionFilterProp="label"
            placeholder="选择应用"
            style={{ width: 260 }}
            options={apps}
            value={appId}
            onChange={setAppId}
          />
        )}
        <Button type="primary" onClick={() => void table.reload()}>
          查询
        </Button>
        <div style={{ flex: 1 }} />
        <Hint>共 {table.total} 条</Hint>
      </Toolbar>

      {mode === 'subject' ? (
        <div style={{ marginBottom: 10 }}>
          <Hint>
            按主体反查会展开用户组、组织与角色的继承授权，用于回答「这个主体为什么能访问该应用」；
            主体 ID 需到对应目录页的详情里查看。
          </Hint>
        </div>
      ) : null}

      <DataTable<AppGrantRow>
        source={table}
        columns={[
          {
            title: '应用',
            dataIndex: 'appId',
            width: 220,
            render: (value: unknown) => appLabelById.get(Number(value)) ?? `#${String(value ?? '-')}`,
          },
          {
            title: '主体',
            dataIndex: 'subjectType',
            width: 150,
            render: (value: unknown, record: AppGrantRow) =>
              `${SUBJECT_TYPE_TEXT[String(value ?? '')] ?? String(value ?? '-')} #${record.subjectId ?? '-'}`,
          },
          { title: '应用内角色', dataIndex: 'appRole', width: 140 },
          {
            title: '到期时间',
            dataIndex: 'expireAt',
            width: 170,
            render: (value: unknown) => (value ? formatTime(String(value)) : '长期'),
          },
          {
            title: '状态',
            dataIndex: 'expired',
            width: 100,
            render: (value: unknown) => <StatusTag value={value ? 'EXPIRED' : 'ACTIVE'} />,
          },
          { title: '授权人', dataIndex: 'createdBy', width: 140 },
        ]}
      />
    </Drawer>
  );
}
