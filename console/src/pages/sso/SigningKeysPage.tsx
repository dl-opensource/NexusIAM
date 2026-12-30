import { useLayoutEffect, useMemo, useState, type ReactNode } from 'react';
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
  type TableColumnsType,
} from 'antd';
import { del, get, post, type PageResult } from '@/api/client';
import { DataTable } from '@/components/DataTable';
import { TenantSelect } from '@/components/EntitySelects';
import { PageContainer } from '@/components/PageContainer';
import { ConfirmAction, Hint, JsonBlock, KeyValue, StatusTag, Toolbar } from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';

/** com.nexusiam.app.vo.SigningKeyVO；私钥永不进 VO，这里能看到的只有公钥与元数据 */
interface SigningKeyRow {
  id: number;
  tenantId?: number;
  platformLevel?: boolean;
  kid?: string;
  algorithm?: string;
  usage?: string;
  keyType?: string;
  status?: string;
  publicKeyPem?: string;
  publicKeyFingerprint?: string;
  hasCertificate?: boolean;
  notBefore?: string;
  notAfter?: string;
  rotatedAt?: string;
  verifiableUntil?: string;
  successorKid?: string;
  createdAt?: string;
  updatedAt?: string;
}

interface JwkSet {
  keys?: unknown[];
}

interface KeyQueryState {
  keyword?: string;
  algorithm?: string;
  usage?: string;
  keyType?: string;
  status?: string;
}

interface GenerateFormValues {
  algorithm: string;
  usage: string;
  keyAlias?: string;
  validityDays?: number | null;
  tenantId?: number | null;
}

interface RotateFormValues {
  algorithm: string;
  usage: string;
  reason?: string;
  tenantId?: number | null;
}

/** com.nexusiam.app.support.SigningAlgorithm；SM2 用于信创场景的国密签名 */
const ALGORITHM_OPTIONS = [
  { label: 'RSA 2048（RS256）', value: 'RSA2048' },
  { label: 'RSA 4096（RS256）', value: 'RSA4096' },
  { label: 'EC P-256（ES256）', value: 'EC-P256' },
  { label: 'EC P-384（ES384）', value: 'EC-P384' },
  { label: 'SM2（国密）', value: 'SM2' },
];

const USAGE_OPTIONS = [
  { label: '签名（SIGNING）', value: 'SIGNING' },
  { label: '加密（ENCRYPTION）', value: 'ENCRYPTION' },
];

const KEY_TYPE_OPTIONS = [
  { label: 'RSA', value: 'RSA' },
  { label: 'EC', value: 'EC' },
  { label: 'SM2', value: 'SM2' },
];

const STATUS_OPTIONS = [
  { label: '待激活', value: 'PENDING' },
  { label: '生效中', value: 'ACTIVE' },
  { label: '已降级', value: 'RETIRED' },
  { label: '已吊销', value: 'REVOKED' },
];

const KEY_STATUS_MAP = {
  PENDING: { text: '待激活', color: 'warning' },
  ACTIVE: { text: '生效中', color: 'success' },
  RETIRED: { text: '已降级' },
  REVOKED: { text: '已吊销', color: 'error' },
};

const USAGE_LABEL: Record<string, string> = { SIGNING: '签名', ENCRYPTION: '加密' };

function timeCell(value: unknown): ReactNode {
  if (value == null || value === '') {
    return <span className="nx-faint">-</span>;
  }
  return (
    <span style={{ whiteSpace: 'nowrap', fontVariantNumeric: 'tabular-nums' }}>{formatTime(String(value))}</span>
  );
}

/**
 * 签名密钥管理。
 *
 * <p>吊销与删除是两件事，所以这里不用 CrudPage 那个通用"删除"按钮：
 * DELETE /api/v1/keys/{id} 在服务端是 revoke —— 记录保留、状态改成 REVOKED、
 * 从此不再出现在 JWKS 与验签集合里。叫"删除"会让用户误认为记录已删除、审计链也中断。</p>
 */
export default function SigningKeysPage() {
  const { hasPermission, isPlatformAdmin } = useSession();
  const canWrite = hasPermission('key:write');
  // 轮换与吊销都不是 key:write：ApiAccessRules 把 POST /keys/rotate 单列为 key:rotate，
  // 把 DELETE /keys/{id} 按模块前缀推成 key:delete。跟着 canWrite 走的话，
  // 只拿到 key:write 的人会看见这两个按钮，而过滤链一律 403 打回。
  const canRotate = hasPermission('key:rotate');
  const canRevoke = hasPermission('key:delete');

  const [generateForm] = Form.useForm<GenerateFormValues>();
  const [rotateForm] = Form.useForm<RotateFormValues>();
  const [filters, setFilters] = useState<KeyQueryState>({});
  const [generating, setGenerating] = useState(false);
  const [generateOpen, setGenerateOpen] = useState(false);
  const [rotateOpen, setRotateOpen] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [detail, setDetail] = useState<SigningKeyRow | null>(null);
  const [jwks, setJwks] = useState<JwkSet | null>(null);
  const [jwksOpen, setJwksOpen] = useState(false);

  const table = usePagedTable<SigningKeyRow, KeyQueryState>(
    (query) => get<PageResult<SigningKeyRow>>('/api/v1/keys', query),
    { pageSize: 20 },
  );

  /**
   * 打开弹窗时把表单 store 重置为本次的 initialValues。
   *
   * <p>FormStore 由 Form.useForm() 持有、存在于本组件中，Modal 的 destroyOnHidden 只销毁
   * {@code <Form>} 组件而不销毁 store。重挂载时 rc-field-form 执行的是
   * {@code store = merge(initialValues, store)}，旧 store 会覆盖新 initialValues，
   * 而生成与轮换的提交路径都只 setOpen(false)、从不 resetFields，因此上一次填写的密钥别名、
   * 有效期与归属租户会保留到下一次打开，按旧值再次生成密钥属于易发生的误操作。
   * resetFields() 执行 {@code store = merge(initialValues)}，可将其重置，
   * 同时清除上次提交失败留下的校验红字。</p>
   *
   * <p>用 useLayoutEffect 而非 useEffect：后者在绘制后才执行，会闪现一帧旧数据。这里只写 resetFields()
   * 即可，前提是**两个弹窗的 initialValues 都是固定常量**。实际时序：rc-dialog
   * 重开弹窗时 animatedVisible 由 useEffect 在渲染之后才置位（DialogWrap 在此之前直接 return null），
   * 因此 {@code <Form>} 比本 effect 晚一个 commit 挂载，挂载时执行的 merge(initialValues, store)
   * 会用旧 store 覆盖新值。常量场景下两边是同一份值，不显现问题；一旦把 initialValues 改为按记录
   * 取值，「编辑 A → 关闭 → 新增」就会显示 A 的数据。该场景的正确写法是不给 {@code <Form>} 传
   * initialValues，改为在这里 resetFields() 之后 setFieldsValue(本次的值)，见 components/CrudPage.tsx。</p>
   *
   * <p>即使用户在关闭动画未结束时立即再次点开（Form 未卸载、store 不会被 destroyOnHidden 清除），
   * generateOpen 由 false 变回 true 同样会触发这里。两个弹窗各持一个 store，因此分开写。</p>
   */
  useLayoutEffect(() => {
    if (generateOpen) {
      generateForm.resetFields();
    }
  }, [generateOpen, generateForm]);

  useLayoutEffect(() => {
    if (rotateOpen) {
      rotateForm.resetFields();
    }
  }, [rotateOpen, rotateForm]);

  const submitGenerate = async () => {
    const values = await generateForm.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setGenerating(true);
    try {
      const body: Record<string, unknown> = {
        algorithm: values.algorithm,
        usage: values.usage,
        validityDays: values.validityDays ?? null,
      };
      if (values.keyAlias && values.keyAlias.trim() !== '') {
        body.keyAlias = values.keyAlias.trim();
      }
      // 平台级密钥（tenant_id = 0）由所有租户共享，只有平台管理员能建
      if (isPlatformAdmin && values.tenantId != null) {
        body.tenantId = values.tenantId;
      }
      await post<SigningKeyRow>('/api/v1/keys', body);
      toastSuccess('密钥已生成，状态为待激活');
      setGenerateOpen(false);
      await table.reload();
    } catch {
      // 拦截器已提示
    } finally {
      setGenerating(false);
    }
  };

  const submitRotate = async () => {
    const values = await rotateForm.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setRotating(true);
    try {
      const body: Record<string, unknown> = {
        algorithm: values.algorithm,
        usage: values.usage,
        reason: values.reason?.trim() || null,
      };
      if (isPlatformAdmin && values.tenantId != null) {
        body.tenantId = values.tenantId;
      }
      await post<SigningKeyRow>('/api/v1/keys/rotate', body);
      toastSuccess('已生成并激活新密钥，原密钥进入验签宽限期');
      setRotateOpen(false);
      await table.reload();
    } catch {
      // 拦截器已提示
    } finally {
      setRotating(false);
    }
  };

  const openJwks = async () => {
    setJwksOpen(true);
    setJwks(null);
    try {
      setJwks(await get<JwkSet>('/api/v1/keys/jwks'));
    } catch {
      // 拦截器已提示
    }
  };

  const columns = useMemo<TableColumnsType<SigningKeyRow>>(() => {
    const built: TableColumnsType<SigningKeyRow> = [
      {
        title: 'kid',
        dataIndex: 'kid',
        width: 260,
        render: (value: unknown, record) => (
          <div>
            <span className="nx-mono">{String(value ?? '-')}</span>
            {record.platformLevel ? <Hint> · 平台级</Hint> : null}
          </div>
        ),
      },
      { title: '算法', dataIndex: 'algorithm', width: 90 },
      {
        title: '用途',
        dataIndex: 'usage',
        width: 80,
        render: (value: unknown) => USAGE_LABEL[String(value ?? '')] ?? String(value ?? '-'),
      },
      { title: '类型', dataIndex: 'keyType', width: 80 },
      {
        title: '状态',
        dataIndex: 'status',
        width: 100,
        render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} map={KEY_STATUS_MAP} />,
      },
      {
        title: '公钥指纹',
        dataIndex: 'publicKeyFingerprint',
        width: 180,
        render: (value: unknown) =>
          value == null || value === '' ? <span className="nx-faint">-</span> : <span className="nx-mono">{String(value)}</span>,
      },
      { title: '生效时间', dataIndex: 'notBefore', width: 170, render: timeCell },
      { title: '到期时间', dataIndex: 'notAfter', width: 170, render: timeCell },
      { title: '可验签至', dataIndex: 'verifiableUntil', width: 170, render: timeCell },
      {
        title: '操作',
        key: '__actions',
        fixed: 'right',
        width: canWrite || canRevoke ? 200 : 90,
        render: (_: unknown, record) => (
          <Space size={2} wrap>
            <Button type="link" size="small" onClick={() => setDetail(record)}>
              公钥
            </Button>
            {canWrite && record.status !== 'ACTIVE' && record.status !== 'REVOKED' ? (
              <ConfirmAction
                danger={false}
                title="激活该密钥？"
                description="同算法同用途下当前的生效密钥会降级为「已降级」，并保留一段验签宽限期。"
                onConfirm={async () => {
                  await post(`/api/v1/keys/${record.id}/activate`);
                  toastSuccess('已激活');
                  await table.reload();
                }}
              >
                激活
              </ConfirmAction>
            ) : null}
            {canRevoke && record.status !== 'REVOKED' ? (
              <ConfirmAction
                title="吊销这把密钥？"
                description="吊销后立即从 JWKS 与验签集合中移除，用它签发的令牌将无法再验证。记录本身保留以供审计。"
                onConfirm={async () => {
                  await del(`/api/v1/keys/${record.id}`);
                  toastSuccess('已吊销');
                  await table.reload();
                }}
              >
                吊销
              </ConfirmAction>
            ) : null}
          </Space>
        ),
      },
    ];
    return built;
    // table.reload 由 usePagedTable 用 useCallback 稳定持有
  }, [canRevoke, canWrite, table]);

  return (
    <PageContainer
      title="签名密钥"
      description="OIDC 令牌（JWKS 公开、id_token 与 access_token 签名）与 SAML 断言都用这里的密钥签名。生成后为待激活状态，需手动激活才参与签发；激活时原密钥自动降级并保留验签宽限期。"
      extra={
        canWrite || canRotate ? (
          <>
            {canRotate ? <Button onClick={() => setRotateOpen(true)}>轮换密钥</Button> : null}
            {canWrite ? (
              <Button type="primary" onClick={() => setGenerateOpen(true)}>
                生成密钥
              </Button>
            ) : null}
          </>
        ) : null
      }
    >
      <Toolbar>
        <Input.Search
          allowClear
          placeholder="kid 关键字"
          style={{ width: 220 }}
          value={filters.keyword ?? ''}
          onChange={(event) => setFilters({ ...filters, keyword: event.target.value })}
          onSearch={() => table.setQuery(filters)}
        />
        <Select
          allowClear
          placeholder="算法"
          style={{ width: 120 }}
          options={[
            { label: 'RS256', value: 'RS256' },
            { label: 'ES256', value: 'ES256' },
            { label: 'ES384', value: 'ES384' },
            { label: 'SM2', value: 'SM2' },
          ]}
          value={filters.algorithm}
          onChange={(value) => setFilters({ ...filters, algorithm: value })}
        />
        <Select
          allowClear
          placeholder="用途"
          style={{ width: 130 }}
          options={USAGE_OPTIONS}
          value={filters.usage}
          onChange={(value) => setFilters({ ...filters, usage: value })}
        />
        <Select
          allowClear
          placeholder="密钥类型"
          style={{ width: 120 }}
          options={KEY_TYPE_OPTIONS}
          value={filters.keyType}
          onChange={(value) => setFilters({ ...filters, keyType: value })}
        />
        <Select
          allowClear
          placeholder="状态"
          style={{ width: 130 }}
          options={STATUS_OPTIONS}
          value={filters.status}
          onChange={(value) => setFilters({ ...filters, status: value })}
        />
        <Button onClick={() => table.setQuery(filters)}>查询</Button>
        <Button
          onClick={() => {
            setFilters({});
            table.resetQuery();
          }}
        >
          重置
        </Button>
        <div style={{ flex: 1 }} />
        <Button onClick={() => void openJwks()}>查看 JWKS</Button>
      </Toolbar>

      <DataTable<SigningKeyRow>
        source={{
          records: table.records,
          loading: table.loading,
          pagination: table.pagination,
          error: table.error,
          onRetry: table.reload,
        }}
        columns={columns}
      />

      <Modal
        title="生成签名密钥"
        open={generateOpen}
        onCancel={() => setGenerateOpen(false)}
        onOk={() => void submitGenerate()}
        confirmLoading={generating}
        okText="生成"
        cancelText="取消"
        width={620}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <Form<GenerateFormValues>
          form={generateForm}
          layout="vertical"
          initialValues={{ algorithm: 'RSA2048', usage: 'SIGNING', validityDays: 730, tenantId: null }}
        >
          <Row gutter={16}>
            <Col span={12}>
              <Form.Item name="algorithm" label="密钥规格" rules={[{ required: true, message: '请选择密钥规格' }]}>
                <Select options={ALGORITHM_OPTIONS} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="usage" label="用途" rules={[{ required: true, message: '请选择用途' }]}>
                <Select options={USAGE_OPTIONS} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="validityDays" label="有效期（天）" tooltip="默认 730 天（2 年），上限 3650">
                <InputNumber style={{ width: '100%' }} min={1} max={3650} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="keyAlias" label="密钥别名" tooltip="仅用于审计与运维辨识，不参与签名">
                <Input maxLength={64} placeholder="如：2026 主签名密钥" />
              </Form.Item>
            </Col>
            {isPlatformAdmin ? (
              <Col span={12}>
                <Form.Item name="tenantId" label="归属租户" tooltip="选「平台级共享」生成 tenant_id = 0 的密钥，对所有租户生效；留空为当前租户">
                  <TenantSelect platform placeholder="留空 = 当前租户" />
                </Form.Item>
              </Col>
            ) : null}
          </Row>
          <Alert type="info" showIcon title="生成后状态为「待激活」，需要在列表里手动激活才会参与签发。" />
        </Form>
      </Modal>

      <Modal
        title="轮换密钥"
        open={rotateOpen}
        onCancel={() => setRotateOpen(false)}
        onOk={() => void submitRotate()}
        confirmLoading={rotating}
        okText="轮换"
        okButtonProps={{ danger: true }}
        cancelText="取消"
        width={620}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <Alert
          type="warning"
          showIcon
          title="轮换会立即激活新密钥"
          description="同算法同用途下当前的生效密钥降级为「已降级」，在宽限期内仍可用于验签，宽限期结束后彻底失效。"
          style={{ marginBottom: 16 }}
        />
        <Form<RotateFormValues>
          form={rotateForm}
          layout="vertical"
          initialValues={{ algorithm: 'RSA2048', usage: 'SIGNING', tenantId: null }}
        >
          <Row gutter={16}>
            <Col span={12}>
              <Form.Item name="algorithm" label="密钥规格" rules={[{ required: true, message: '请选择密钥规格' }]}>
                <Select options={ALGORITHM_OPTIONS} />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="usage" label="用途" rules={[{ required: true, message: '请选择用途' }]}>
                <Select options={USAGE_OPTIONS} />
              </Form.Item>
            </Col>
            {isPlatformAdmin ? (
              <Col span={12}>
                <Form.Item name="tenantId" label="归属租户" tooltip="留空为当前租户；选「平台级共享」表示轮换 tenant_id = 0 的平台级密钥">
                  <TenantSelect platform placeholder="留空 = 当前租户" />
                </Form.Item>
              </Col>
            ) : null}
            <Col span={24}>
              <Form.Item name="reason" label="轮换原因（写入审计）">
                <Input.TextArea rows={2} placeholder="如：年度轮换 / 私钥疑似泄露" />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>

      <Modal title="JWKS 公钥集合" open={jwksOpen} onCancel={() => setJwksOpen(false)} footer={<Button onClick={() => setJwksOpen(false)}>关闭</Button>} width={760} destroyOnHidden>
        <Hint>这是对外公开的端点 GET /api/v1/keys/jwks，应用侧的 JWKS URI 就填它。只包含公钥，不含任何私钥材料。</Hint>
        <div style={{ marginTop: 10 }}>
          <JsonBlock value={jwks ?? { keys: [] }} maxHeight={420} />
        </div>
      </Modal>

      <Drawer title="公钥详情" size={720} open={detail !== null} onClose={() => setDetail(null)} destroyOnHidden>
        {detail ? (
          <>
            <KeyValue
              items={[
                { label: 'kid', value: <span className="nx-mono">{detail.kid}</span> },
                { label: '状态', value: <StatusTag value={detail.status ?? null} map={KEY_STATUS_MAP} /> },
                { label: '算法', value: detail.algorithm },
                { label: '用途', value: USAGE_LABEL[String(detail.usage ?? '')] ?? detail.usage },
                { label: '密钥类型', value: detail.keyType },
                { label: '归属', value: detail.platformLevel ? '平台级（全租户共享）' : `租户 ${detail.tenantId ?? '-'}` },
                { label: '是否带证书', value: detail.hasCertificate === true ? '是' : '否' },
                { label: '公钥指纹', value: detail.publicKeyFingerprint },
                { label: '生效时间', value: detail.notBefore },
                { label: '到期时间', value: detail.notAfter },
                { label: '最近轮换时间', value: detail.rotatedAt },
                { label: '可验签至', value: detail.verifiableUntil },
                { label: '后继密钥 kid', value: detail.successorKid },
                { label: '创建时间', value: detail.createdAt },
              ]}
              columns={2}
            />
            <div style={{ marginTop: 20 }}>
              <Hint>公钥 PEM（SAML SP 侧需要它来验证断言签名）</Hint>
              <div style={{ marginTop: 6 }}>
                <JsonBlock value={detail.publicKeyPem ?? ''} maxHeight={260} />
              </div>
            </div>
          </>
        ) : null}
      </Drawer>
    </PageContainer>
  );
}
