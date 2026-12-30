import { useEffect, useLayoutEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Col,
  Drawer,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Select,
  Space,
  Switch,
  Tag,
  Typography,
  type TableColumnsType,
} from 'antd';
import { get, post, put, del, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { AppSelect, MfaPolicySelect } from '@/components/EntitySelects';
import { PageContainer } from '@/components/PageContainer';
import { ConfirmAction, Hint, JsonBlock, KeyValue, StatusTag, TagList, ToneTag, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

/** com.nexusiam.mfa.impl.vo.MfaPolicyVO */
interface MfaPolicyRow {
  id?: number;
  tenantId?: number;
  name?: string;
  description?: string;
  mode?: string;
  factors?: string[];
  preferredFactor?: string;
  riskThreshold?: number;
  rememberDeviceDays?: number;
  conditions?: Record<string, unknown> | null;
  allowRecoveryCode?: boolean;
  enforceEnrollment?: boolean;
  status?: string;
  /** 是否为本租户的默认策略：后端生效解析只识别这一条，同租户内至多一条为 true */
  isDefault?: boolean;
  platform?: boolean;
  builtin?: boolean;
  createdAt?: string;
  updatedAt?: string;
}

/** com.nexusiam.mfa.impl.MfaPolicyController.Options */
interface MfaOptions {
  modes?: string[];
  factors?: string[];
}

interface FormValues {
  name?: string;
  description?: string;
  mode?: string;
  factors?: string[];
  preferredFactor?: string;
  riskThreshold?: number;
  rememberDeviceDays?: number;
  conditions?: string;
  allowRecoveryCode?: boolean;
  enforceEnrollment?: boolean;
  status?: string;
}

const MODE_LABEL: Record<string, string> = {
  ALWAYS: '每次都验',
  ADAPTIVE: '按风险自适应',
  CONDITIONAL: '按条件触发',
  NEVER: '从不',
};

const FACTOR_LABEL: Record<string, string> = {
  PASSKEY: 'Passkey',
  WEBAUTHN: 'WebAuthn 安全密钥',
  TOTP: 'TOTP 动态口令',
  PUSH: '推送确认',
  EMAIL_OTP: '邮箱验证码',
  SMS_OTP: '短信验证码',
  MAGIC_LINK: '魔法链接',
  RECOVERY_CODE: '恢复码',
};

/**
 * conditions 支持的键取自 com.nexusiam.mfa.impl.MfaConditionEvaluator，
 * 这里只作为占位提示；键名改动必须同步改后端，否则会出现「填了但不生效」。
 */
const CONDITIONS_PLACEHOLDER = `{
  "logic": "ANY",
  "ipRanges": ["10.0.0.0/8"],
  "excludeIpRanges": [],
  "countries": ["CN"],
  "excludeCountries": [],
  "timeRanges": [{ "start": "22:00", "end": "06:00" }],
  "daysOfWeek": [6, 7],
  "complianceStatus": ["NON_COMPLIANT"],
  "newDevice": true,
  "trustedDevice": false,
  "appSensitivity": ["HIGH"],
  "minRiskScore": 40
}`;

/**
 * MFA 策略。
 *
 * <p>不用 CrudPage 的原因有两个，都是「渲染了就会骗人」：</p>
 * <ol>
 *   <li>列表里混着平台级策略（{@code tenant_id=0}）。它对所有租户<b>可见</b>，
 *       但只有平台管理员能改，后端会直接抛
 *       {@code FORBIDDEN 平台级策略只能由平台管理员修改}。CrudPage 的编辑/删除按钮
 *       是整表级开关，做不到按行隐藏，租户管理员会点出一个必然 403 的按钮。</li>
 *   <li>{@code factors} 的<b>顺序就是优先级</b>，而 CrudPage 的 multiselect
 *       在提交时会把数组 join 成逗号串；后端要的是数组。这里保留数组，
 *       并在多选框下方用一行文字列出当前优先级顺序。</li>
 * </ol>
 */
export default function MfaPoliciesPage() {
  const { hasPermission, isPlatformAdmin } = useSession();
  const [form] = Form.useForm<FormValues>();
  const [options, setOptions] = useState<MfaOptions>({});
  const [draft, setDraft] = useState<{ keyword?: string; mode?: string }>({});
  const [editing, setEditing] = useState<{ mode: 'create' | 'edit'; record?: MfaPolicyRow } | null>(null);
  const [detail, setDetail] = useState<MfaPolicyRow | null>(null);
  const [saving, setSaving] = useState(false);
  const [effectiveOpen, setEffectiveOpen] = useState(false);

  /**
   * 打开弹窗时把表单 store 对齐到本次应该有的值。
   *
   * <p>刻意不给 {@code <Form initialValues>}：FormStore 由 useForm() 持有、存在于本组件中，Modal 的
   * destroyOnHidden 只销毁 {@code <Form>} 而不销毁它，rc-field-form 的 destroyForm 也只清 store、
   * 从不清 initialValues。而 rc-dialog 重开弹窗时 animatedVisible 由 useEffect 在渲染**之后**才
   * 置位（DialogWrap 在此之前直接 return null），因此 {@code <Form>} 比本 effect 晚一个 commit
   * 挂载：本 effect 先 resetFields() 把 store 填成**上一次**的 initialValues，随后挂载执行的
   * merge(新值, store) 又让旧 store 覆盖新值，表现为「编辑某条策略 → 关闭 → 点新增」时新增
   * 窗口中是上一条的因子与条件，点击保存会把该组 MFA 要求写入一条新建的策略。</p>
   *
   * <p>让 FormStore 的 initialValues 恒为 {}、本次的值一律用 setFieldsValue 显式写入后，结果与
   * 挂载时序无关。同时清除上次提交失败留下的校验红字。用 useLayoutEffect 而非 useEffect：
   * 后者在绘制后才执行，会闪现一帧旧数据。editing 引用变化同样会触发这里，因此在关闭动画未结束、
   * Form 尚未卸载时切换到另一行也能对齐；useWatch 的 mode / factors 会随 store 一起更新，
   * 条件区按需要收起。</p>
   */
  useLayoutEffect(() => {
    if (editing) {
      form.resetFields();
      form.setFieldsValue(initialValues(editing));
    }
  }, [editing, form]);

  const canWrite = hasPermission('mfa:write');
  const canDelete = hasPermission('mfa:delete');

  const table = usePagedTable<MfaPolicyRow, { keyword?: string; mode?: string }>(
    (query) => get<PageResult<MfaPolicyRow>>('/api/v1/mfa-policies', query),
    { pageSize: 20 },
  );

  useEffect(() => {
    get<MfaOptions>('/api/v1/mfa-policies/options')
      .then((data) => setOptions(data ?? {}))
      .catch(() => setOptions({}));
  }, []);

  const modeOptions = useMemo(
    () => (options.modes ?? []).map((mode) => ({ value: mode, label: MODE_LABEL[mode] ?? mode })),
    [options.modes],
  );
  const factorOptions = useMemo(
    () => (options.factors ?? []).map((factor) => ({ value: factor, label: FACTOR_LABEL[factor] ?? factor })),
    [options.factors],
  );

  /** 平台级策略对租户管理员只读；平台管理员可以维护。后端 requireOwned 用的是同一个判据。 */
  const editable = (record: MfaPolicyRow) => canWrite && (!record.platform || isPlatformAdmin);
  const deletable = (record: MfaPolicyRow) =>
    canDelete && !record.builtin && (!record.platform || isPlatformAdmin);
  /**
   * 「设为默认」的可见条件必须与后端的可执行条件一致。
   *
   * <p>已经是默认的不提供：点击属于空操作；停用的也不给——后端会以
   * {@code OPERATION_NOT_ALLOWED 停用状态下不能设为默认} 拒绝。
   * 给一个必然报错或必然无效的按钮，与给一个必然 403 的按钮是同一类缺陷。</p>
   */
  const markable = (record: MfaPolicyRow) =>
    editable(record) && record.isDefault !== true && record.status === 'ACTIVE';

  const columns = useMemo<TableColumnsType<MfaPolicyRow>>(
    () => [
      {
        title: '策略名称',
        dataIndex: 'name',
        render: (value: unknown, record) => (
          <Space size={6} wrap>
            <span>{String(value ?? '-')}</span>
            {record.platform ? <Tag color="default">平台级</Tag> : null}
            {record.builtin ? <Tag color="default">内置兜底</Tag> : null}
          </Space>
        ),
      },
      {
        title: '模式',
        dataIndex: 'mode',
        width: 140,
        render: (value: unknown) => <Tag style={{ marginInlineEnd: 0 }}>{MODE_LABEL[String(value)] ?? String(value ?? '-')}</Tag>,
      },
      {
        title: '因子（顺序即优先级）',
        dataIndex: 'factors',
        render: (value: unknown) => (
          <TagList values={Array.isArray(value) ? value.map(String) : []} max={4} />
        ),
      },
      { title: '风险阈值', dataIndex: 'riskThreshold', width: 100 },
      { title: '可信设备免验(天)', dataIndex: 'rememberDeviceDays', width: 140 },
      {
        title: '状态',
        dataIndex: 'status',
        width: 100,
        render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} />,
      },
      {
        title: '生效',
        dataIndex: 'isDefault',
        width: 120,
        render: (_: unknown, record) => effectiveBadge(record),
      },
      {
        title: '更新时间',
        dataIndex: 'updatedAt',
        width: 170,
        render: (value: unknown) =>
          value == null || value === '' ? (
            <span className="nx-faint">-</span>
          ) : (
            <span style={{ whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>{formatTime(String(value))}</span>
          ),
      },
      {
        title: '操作',
        key: '__actions',
        fixed: 'right',
        width: 280,
        render: (_: unknown, record) => (
          <Space size={2} wrap>
            <Button type="link" size="small" onClick={() => setDetail(record)}>
              详情
            </Button>
            {editable(record) ? (
              <Button type="link" size="small" onClick={() => setEditing({ mode: 'edit', record })}>
                编辑
              </Button>
            ) : null}
            {markable(record) ? (
              <ConfirmAction
                danger={false}
                okText="设为默认"
                title="把这条策略设为默认 MFA 策略？"
                description={
                  `生效解析只识别被标记为默认的那一条。切换后，${record.platform ? '所有没有自身默认策略的租户' : '本租户'}`
                  + '内没有单独绑定策略的登录（包括控制台自身的登录）都会改用这条策略的认证强度。'
                  + '原默认策略会保留为「启用、但不作为默认」，仍可被应用单独绑定。'
                }
                onConfirm={async () => {
                  await post(`/api/v1/mfa-policies/${record.id}/default`);
                  toastSuccess('已设为默认策略');
                  await table.reload();
                }}
              >
                设为默认
              </ConfirmAction>
            ) : null}
            {deletable(record) ? (
              <ConfirmAction
                title="确认删除该 MFA 策略？"
                description="删除后引用它的应用会回落到租户默认或平台级策略，不会变成「不需要 MFA」。默认策略本身不允许删除，请先切换默认策略。"
                onConfirm={async () => {
                  await del(`/api/v1/mfa-policies/${record.id}`);
                  toastSuccess('已删除');
                  await table.reload();
                }}
              >
                删除
              </ConfirmAction>
            ) : null}
          </Space>
        ),
      },
    ],
    // editable/deletable/markable 只依赖权限与会话，table.reload 由 usePagedTable 稳定持有
    [canWrite, canDelete, isPlatformAdmin, table],
  );

  const submit = async () => {
    if (!editing) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    const payload: Record<string, unknown> = {
      name: values.name?.trim(),
      description: values.description?.trim() || null,
      mode: values.mode ?? 'ADAPTIVE',
      factors: values.factors ?? [],
      preferredFactor: values.preferredFactor || null,
      riskThreshold: values.riskThreshold ?? 60,
      rememberDeviceDays: values.rememberDeviceDays ?? 30,
      allowRecoveryCode: values.allowRecoveryCode !== false,
      enforceEnrollment: values.enforceEnrollment === true,
      status: values.status ?? 'ACTIVE',
      conditions: parseConditions(values.conditions),
    };
    setSaving(true);
    try {
      if (editing.mode === 'create') {
        await post('/api/v1/mfa-policies', payload);
        toastSuccess('创建成功');
      } else {
        await put(`/api/v1/mfa-policies/${editing.record?.id}`, payload);
        toastSuccess('保存成功');
      }
      setEditing(null);
      await table.reload();
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setSaving(false);
    }
  };

  const watchedMode = Form.useWatch('mode', form);
  const watchedFactors = Form.useWatch('factors', form);

  const detailItems = detail
    ? [
        { label: '策略名称', value: detail.name },
        { label: 'ID', value: detail.id },
        { label: '模式', value: MODE_LABEL[detail.mode ?? ''] ?? detail.mode },
        {
          label: '状态',
          value: <StatusTag value={detail.status ?? null} />,
        },
        {
          label: '是否默认策略',
          value: !detail.isDefault
            ? '否'
            : detail.status === 'ACTIVE'
              ? '是（生效的就是这一条）'
              : '是，但已停用：当前不生效，解析会继续向下取平台默认或内置兜底',
        },
        { label: '因子（顺序即优先级）', value: <TagList values={detail.factors ?? []} /> },
        { label: '首选因子', value: detail.preferredFactor },
        { label: '风险阈值', value: detail.riskThreshold },
        { label: '可信设备免验（天）', value: detail.rememberDeviceDays },
        { label: '允许恢复码', value: detail.allowRecoveryCode ? '是' : '否' },
        { label: '强制注册因子', value: detail.enforceEnrollment ? '是' : '否' },
        { label: '来源', value: detail.builtin ? '内置兜底' : detail.platform ? '平台级' : '租户级' },
        { label: '租户 ID', value: detail.tenantId },
        { label: '描述', value: detail.description },
        { label: '创建时间', value: detail.createdAt ? formatTime(detail.createdAt) : null },
        { label: '更新时间', value: detail.updatedAt ? formatTime(detail.updatedAt) : null },
      ]
    : [];

  return (
    <PageContainer
      title="MFA 策略"
      description="决定何时要求第二因子、按何种顺序尝试因子、可信设备可免验的时长。解析顺序为 应用绑定 > 租户默认 > 平台默认 > 内置兜底；后两档取「生效」列标出的那一条默认策略——启用多条既不会叠加，也不会按创建顺序取第一条。"
    >
      <Toolbar>
        <Input.Search
          allowClear
          placeholder="策略名称"
          style={{ width: 220 }}
          value={draft.keyword ?? ''}
          onChange={(event) => setDraft({ ...draft, keyword: event.target.value })}
          onSearch={() => table.setQuery(draft)}
        />
        <Select
          allowClear
          placeholder="触发模式"
          style={{ width: 180 }}
          options={modeOptions}
          value={draft.mode}
          onChange={(value) => setDraft({ ...draft, mode: value })}
        />
        <Button onClick={() => table.setQuery(draft)}>查询</Button>
        <Button
          onClick={() => {
            setDraft({});
            table.resetQuery();
          }}
        >
          重置
        </Button>
        <div style={{ flex: 1 }} />
        <Button onClick={() => setEffectiveOpen(true)}>解析生效策略</Button>
        {canWrite ? (
          <Button type="primary" onClick={() => setEditing({ mode: 'create' })}>
            新增策略
          </Button>
        ) : null}
      </Toolbar>

      <DataTable<MfaPolicyRow>
        source={{
          records: table.records,
          loading: table.loading,
          pagination: table.pagination,
          error: table.error,
          onRetry: table.reload,
        }}
        rowKey="id"
        columns={columns}
      />

      <Modal
        title={editing?.mode === 'create' ? '新增 MFA 策略' : '编辑 MFA 策略'}
        open={editing !== null}
        onCancel={() => setEditing(null)}
        onOk={() => void submit()}
        confirmLoading={saving}
        okText="保存"
        cancelText="取消"
        width={820}
        destroyOnHidden
        mask={{ closable: false }}
      >
        {/* 不给 initialValues：FormStore 自己会存一份，而 destroyForm 清 store 时不清它，
            留着就会在下次打开时被 merge 回来（详见上面 useLayoutEffect 的说明）。
            值统一由那个 effect 用 setFieldsValue 写入。关闭时那次 resetFields 负责清空 store。 */}
        <Form form={form} layout="vertical">
          {editing?.record?.platform ? (
            <Alert
              type="warning"
              showIcon
              style={{ marginBottom: 16 }}
              title="这是平台级策略"
              description="tenant_id=0，对所有租户可见，只有平台管理员能修改；若你不是平台管理员，保存会被后端拒绝。它只在「被标为平台默认、且该租户没有自己的默认策略」时才对某个租户生效，或者由应用显式绑定。"
            />
          ) : null}
          <Row gutter={16}>
            <Col span={12}>
              <Form.Item
                name="name"
                label="策略名称"
                tooltip="同租户内唯一"
                rules={[{ required: true, message: '请填写策略名称' }, { max: 64, message: '最长 64 字符' }]}
              >
                <Input allowClear placeholder="如：财务系统强制双因子" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="mode" label="触发模式" tooltip="NEVER 表示这个范围内的登录一律不做二次验证">
                <Select options={modeOptions} />
              </Form.Item>
            </Col>
            <Col span={24}>
              <Form.Item name="description" label="描述" rules={[{ max: 512, message: '最长 512 字符' }]}>
                <Input.TextArea rows={2} allowClear />
              </Form.Item>
            </Col>
            <Col span={24}>
              <Form.Item
                name="factors"
                label="启用的因子"
                tooltip="选中顺序即尝试优先级，第一个是首选因子"
                rules={[
                  {
                    validator: (_, value: unknown) =>
                      watchedMode === 'NEVER' || (Array.isArray(value) && value.length > 0)
                        ? Promise.resolve()
                        : Promise.reject(new Error('至少启用一个因子')),
                  },
                ]}
              >
                <Select mode="multiple" allowClear options={factorOptions} placeholder="按需要的优先级依次选择" />
              </Form.Item>
            </Col>
            {Array.isArray(watchedFactors) && watchedFactors.length > 1 ? (
              <Col span={24}>
                <Hint>当前优先级：{watchedFactors.map((factor) => FACTOR_LABEL[factor] ?? factor).join(' → ')}</Hint>
              </Col>
            ) : null}
            <Col span={12}>
              <Form.Item
                name="preferredFactor"
                label="首选因子"
                tooltip="留空则取上面因子列表的第一个"
              >
                <Select allowClear options={factorOptions} placeholder="默认取第一个" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                name="riskThreshold"
                label="风险阈值"
                tooltip="仅 ADAPTIVE 模式生效：登录风险分达到该值即要求二次验证，0-100"
              >
                <InputNumber style={{ width: '100%' }} min={0} max={100} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                name="rememberDeviceDays"
                label="可信设备免验天数"
                tooltip="0 表示每次都验。ALWAYS 模式不适用该豁免，它要求每次都验证。"
              >
                <InputNumber style={{ width: '100%' }} min={0} max={365} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="status" label="状态">
                <Select
                  options={[
                    { value: 'ACTIVE', label: '启用' },
                    { value: 'DISABLED', label: '停用' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="allowRecoveryCode" label="允许恢复码" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                name="enforceEnrollment"
                label="强制注册因子"
                tooltip="开启后，未注册任何因子的账号在登录时会被要求先注册"
                valuePropName="checked"
              >
                <Switch />
              </Form.Item>
            </Col>
            {watchedMode === 'CONDITIONAL' ? (
              <Col span={24}>
                <Form.Item
                  name="conditions"
                  label="触发条件（JSON 对象）"
                  tooltip="logic 为 ANY 时命中任意一条即触发，ALL 时需全部命中。未出现的键视为不参与判定。"
                  rules={[
                    { required: true, message: 'CONDITIONAL 模式必须提供触发条件' },
                    {
                      validator: (_, value: unknown) => {
                        const text = typeof value === 'string' ? value.trim() : '';
                        if (text === '') {
                          return Promise.resolve();
                        }
                        const parsed = parseConditions(text);
                        if (parsed === undefined) {
                          return Promise.reject(new Error('不是合法的 JSON 对象'));
                        }
                        if (!parsed || Object.keys(parsed).length === 0) {
                          return Promise.reject(new Error('条件不能是空对象，否则任何登录都不会触发'));
                        }
                        return Promise.resolve();
                      },
                    },
                  ]}
                >
                  <Input.TextArea rows={10} className="nx-mono" placeholder={CONDITIONS_PLACEHOLDER} />
                </Form.Item>
              </Col>
            ) : (
              <Col span={24}>
                <Hint>触发条件仅在 CONDITIONAL 模式下生效，切换模式后保存会把已存的条件清空。</Hint>
              </Col>
            )}
          </Row>
        </Form>
      </Modal>

      <Drawer title="策略详情" size={720} open={detail !== null} onClose={() => setDetail(null)} destroyOnHidden>
        {detail ? (
          <>
            {detail.platform ? (
              <Alert
                type="info"
                showIcon
                style={{ marginBottom: 16 }}
                title="平台级策略"
                description="tenant_id=0，对所有租户可见，只有平台管理员能修改。它仅在该租户没有自身默认策略时对该租户兜底，或者由应用显式绑定。"
              />
            ) : null}
            <KeyValue items={detailItems} columns={2} />
            {detail.conditions ? (
              <div style={{ marginTop: 20 }}>
                <Hint>触发条件</Hint>
                <div style={{ marginTop: 6 }}>
                  <JsonBlock value={detail.conditions} />
                </div>
              </div>
            ) : null}
            <div style={{ marginTop: 20 }}>
              <Hint>原始数据</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={detail} />
              </div>
            </div>
          </>
        ) : null}
      </Drawer>

      <EffectiveResolver open={effectiveOpen} onClose={() => setEffectiveOpen(false)} />
    </PageContainer>
  );
}

/** 解析结果中 builtin=true 表示库中不存在该行，是代码中的兜底策略。 */
function EffectiveResolver({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [form] = Form.useForm<{ appId?: number; policyId?: number }>();
  const [result, setResult] = useState<MfaPolicyRow | null>(null);
  const [loading, setLoading] = useState(false);

  const run = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setLoading(true);
    try {
      const data = await get<MfaPolicyRow>('/api/v1/mfa-policies/effective', {
        appId: values.appId ?? undefined,
        policyId: values.policyId ?? undefined,
      });
      setResult(data ?? null);
    } catch {
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <Modal
      title="解析实际生效的策略"
      open={open}
      onCancel={onClose}
      footer={<Button onClick={onClose}>关闭</Button>}
      width={720}
      destroyOnHidden
    >
      <Typography.Paragraph type="secondary" style={{ fontSize: 13 }}>
        按 显式指定 &gt; 应用绑定 &gt; 租户默认 &gt; 平台默认 &gt; 内置兜底 的顺序解析。后两档取被标记为默认的那一条；
        任何一档命中已停用的策略都会跳过并继续向下解析。两个参数都留空即解析「没有任何应用绑定时的默认策略」。
      </Typography.Paragraph>
      <Form form={form} layout="inline">
        <Form.Item name="appId" label="应用" tooltip="按应用名称或 client_id 搜索；留空表示不按应用绑定解析">
          <AppSelect style={{ width: 200 }} placeholder="可留空" />
        </Form.Item>
        <Form.Item name="policyId" label="指定策略" tooltip="显式指定优先级最高，会直接盖过应用绑定与默认策略">
          <MfaPolicySelect style={{ width: 200 }} placeholder="可留空" />
        </Form.Item>
        <Form.Item>
          <Button type="primary" loading={loading} onClick={() => void run()}>
            解析
          </Button>
        </Form.Item>
      </Form>
      {result ? (
        <div style={{ marginTop: 16 }}>
          {result.builtin ? (
            <Alert
              type="warning"
              showIcon
              style={{ marginBottom: 12 }}
              title="命中的是内置兜底策略"
              description="库中并不存在该行（id=0），即该范围内没有任何显式配置，认证强度完全由代码默认值决定。"
            />
          ) : null}
          <KeyValue
            columns={2}
            items={[
              { label: '策略名称', value: result.name },
              { label: '策略 ID', value: result.id },
              { label: '来源', value: result.builtin ? '内置兜底' : result.platform ? '平台级' : '租户级' },
              { label: '模式', value: MODE_LABEL[result.mode ?? ''] ?? result.mode },
              { label: '因子', value: <TagList values={result.factors ?? []} /> },
              { label: '风险阈值', value: result.riskThreshold },
              { label: '可信设备免验（天）', value: result.rememberDeviceDays },
              { label: '允许恢复码', value: result.allowRecoveryCode ? '是' : '否' },
              { label: '强制注册因子', value: result.enforceEnrollment ? '是' : '否' },
              {
                label: '状态',
                value: <StatusTag value={result.status ?? null} />,
              },
            ]}
          />
          {result.conditions ? (
            <div style={{ marginTop: 16 }}>
              <Hint>触发条件</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={result.conditions} maxHeight={220} />
              </div>
            </div>
          ) : null}
        </div>
      ) : null}
    </Modal>
  );
}

/**
 * 「生效」列。三种状态，不是两种。
 *
 * <p>「默认但已停用」必须单独显示，不能留空：留空时管理员看到的是「一条都没生效」，
 * 却无法得知原因。此时解析已落到平台默认或内置兜底，而内置兜底是 ADAPTIVE + 阈值 60，
 * 可能远弱于刚停用的那条。该状态是区分「哪个策略实际生效」的必要信息。</p>
 */
function effectiveBadge(record: MfaPolicyRow) {
  if (record.isDefault !== true) {
    return <span className="nx-faint">-</span>;
  }
  return record.status === 'ACTIVE' ? (
    <ToneTag tone="success">生效中</ToneTag>
  ) : (
    <ToneTag tone="warning">默认·已停用</ToneTag>
  );
}

function initialValues(
  editing: { mode: 'create' | 'edit'; record?: MfaPolicyRow } | null,
): FormValues {
  if (!editing) {
    return {};
  }
  if (editing.mode === 'create') {
    return {
      mode: 'ADAPTIVE',
      factors: [],
      riskThreshold: 60,
      rememberDeviceDays: 30,
      allowRecoveryCode: true,
      enforceEnrollment: false,
      status: 'ACTIVE',
    };
  }
  const record = editing.record;
  if (!record) {
    return {};
  }
  return {
    name: record.name,
    description: record.description,
    mode: record.mode ?? 'ADAPTIVE',
    factors: record.factors ?? [],
    preferredFactor: record.preferredFactor ?? undefined,
    riskThreshold: record.riskThreshold ?? 60,
    rememberDeviceDays: record.rememberDeviceDays ?? 30,
    conditions: record.conditions ? JSON.stringify(record.conditions, null, 2) : undefined,
    allowRecoveryCode: record.allowRecoveryCode !== false,
    enforceEnrollment: record.enforceEnrollment === true,
    status: record.status ?? 'ACTIVE',
  };
}

/** 返回 undefined 表示不是合法 JSON 对象，交给表单校验器报错。 */
function parseConditions(text?: string | null): Record<string, unknown> | null | undefined {
  if (text == null || text.trim() === '') {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed == null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return undefined;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
}
