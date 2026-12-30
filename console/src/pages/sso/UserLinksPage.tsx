import { useEffect, useMemo, useState } from 'react';
import { Alert, Button, Col, Form, Input, Modal, Row, Select } from 'antd';
import { patch, post } from '@/api/client';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { PersonSelect } from '@/components/PersonSelect';
import { Hint, JsonBlock, StatusTag } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatTime } from '@/utils/format';
import { upstreamApi, type UpstreamIdp, type UserLink } from '@/api/upstream';

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

const BIND_MODE_OPTIONS = [
  { label: '管理员建立（ADMIN）', value: 'ADMIN' },
  { label: '用户自助认领（MANUAL）', value: 'MANUAL' },
];

const BIND_MODE_TEXT: Record<string, string> = {
  AUTO: '自动关联',
  MANUAL: '自助认领',
  ADMIN: '管理员建立',
};

function textOf(value: unknown, fallback = '-'): string {
  return value == null || value === '' ? fallback : String(value);
}

/** rawProfile 存的是上游原始 JSON 的字符串形态，能解析就按对象展示。 */
function profileOf(raw?: string | null): unknown {
  if (raw == null || raw.trim() === '') {
    return null;
  }
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

interface LinkFormValues {
  userId?: number;
  idpId?: number;
  externalId?: string;
  unionId?: string;
  displayName?: string;
  email?: string;
  avatar?: string;
  bindMode?: string;
}

/**
 * 手工建立关联的入口按钮与表单。
 *
 * 按钮和弹窗一起挂在 CrudPage 的 toolbarExtra 上，为的是拿到 CrudContext.reload ——
 * 建完关联必须让列表当场刷新，否则管理员会以为没保存成功再点一次，
 * 第二次会撞「该上游身份已经关联到用户」的冲突提示。
 *
 * 不提供编辑：能改的只有 openId / unionId，而这两项是关联主键，
 * 改一个字符等于把这条关联指到上游的另一个人身上。上游身份变了就解除再重建，
 * 后端在同一上游身份已属于他人时也是这么提示的。
 */
function ManualLinkButton({
  idpOptions,
  onDone,
}: {
  idpOptions: { label: string; value: number }[];
  onDone: () => void;
}) {
  const [form] = Form.useForm<LinkFormValues>();
  const [open, setOpen] = useState(false);
  const [saving, setSaving] = useState(false);

  const close = () => {
    setOpen(false);
    form.resetFields();
  };

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setSaving(true);
    try {
      await post('/api/v1/user-links', {
        ...values,
        externalId: values.externalId?.trim(),
        unionId: values.unionId?.trim() || undefined,
      });
      toastSuccess('关联已建立');
      close();
      onDone();
    } catch {
      // 拦截器已提示；保留表单内容让管理员改完重试
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <Button type="primary" onClick={() => setOpen(true)}>
        手工关联
      </Button>
      <Modal
        title="手工建立账号关联"
        open={open}
        onCancel={close}
        onOk={() => void submit()}
        okText="建立关联"
        cancelText="取消"
        confirmLoading={saving}
        width={720}
        destroyOnHidden
        mask={{ closable: false }}
      >
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 14 }}
          title="这是一次账号授权"
          description="关联一旦建立，持有这个上游身份的人就能直接登录对应的平台账号，不再需要口令。请先确认这个上游身份确实属于这个人。"
        />
        <Form form={form} layout="vertical" initialValues={{ bindMode: 'ADMIN' }}>
          <Row gutter={16}>
            <Col span={12}>
              <Form.Item
                name="userId"
                label="平台用户"
                rules={[{ required: true, message: '请选择平台用户' }]}
                tooltip="按登录名、姓名或邮箱搜索。关联一旦建立，持有这个上游身份的人就能免口令登录该账号，请务必确认选的是同一个人"
              >
                <PersonSelect placeholder="搜索并选择平台用户" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="idpId" label="上游身份源" rules={[{ required: true, message: '请选择上游身份源' }]}>
                <Select showSearch optionFilterProp="label" options={idpOptions} placeholder="选择上游身份源" />
              </Form.Item>
            </Col>
            <Col span={24}>
              <Form.Item
                name="externalId"
                label="上游用户标识（openId / sub）"
                rules={[{ required: true, message: '请填写上游用户标识' }]}
                tooltip="上游返回的用户唯一标识。与上游身份源一起构成唯一约束，同一个上游身份只能属于一个人"
              >
                <Input className="nx-mono" placeholder="如 o6_bmjrPTlm6_2sgVt7hMZOPfL2M" />
              </Form.Item>
            </Col>
            <Col span={24}>
              <Form.Item
                name="unionId"
                label="上游联合标识（unionId）"
                tooltip="只在微信 / 钉钉这类多应用体系的厂商里存在；填了它，登录时优先按 unionId 匹配"
              >
                <Input className="nx-mono" placeholder="留空表示该厂商没有 unionId" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="displayName" label="上游昵称">
                <Input placeholder="上游那边的显示名" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="email" label="上游邮箱" tooltip="仅用于展示，不参与关联匹配">
                <Input placeholder="someone@example.com" />
              </Form.Item>
            </Col>
            <Col span={24}>
              <Form.Item name="avatar" label="上游头像地址">
                <Input className="nx-mono" placeholder="https://…" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="bindMode" label="绑定方式标记">
                <Select options={BIND_MODE_OPTIONS} />
              </Form.Item>
            </Col>
          </Row>
        </Form>
      </Modal>
    </>
  );
}

/**
 * 账号关联：上游身份 ↔ 平台账号的对照表。
 *
 * 联邦登录的所有关联决策最终都落在这里 —— 列表里的每一行都意味着
 * 「持有这个上游身份的人可以登进这个平台账号」。因此解除与停用都使用显式确认，
 * 而后端算出「这是唯一登录方式」的行会额外给出强制解除入口，并把阻断原因摊开写清楚。
 */
export default function UserLinksPage() {
  const { hasPermission } = useSession();
  const [idps, setIdps] = useState<UpstreamIdp[]>([]);

  useEffect(() => {
    upstreamApi
      .page({ pageNum: 1, pageSize: 200 })
      .then((page) => setIdps(page?.records ?? []))
      .catch(() => setIdps([]));
  }, []);

  const idpOptions = useMemo(
    () =>
      idps.map((item) => ({
        label: `${item.name ?? item.code ?? `#${item.id}`}（${item.code ?? '-'} · ${item.typeLabel ?? item.type ?? '-'}）`,
        value: item.id,
      })),
    [idps],
  );

  const providerTypeOptions = useMemo(
    () =>
      Array.from(new Set(idps.map((item) => item.type).filter((type): type is string => type != null && type !== ''))).map(
        (type) => ({ label: type, value: type }),
      ),
    [idps],
  );

  const config: CrudConfig<UserLink> = {
    title: '账号关联',
    description:
      '上游身份与平台账号关联',
    api: '/api/v1/user-links',
    permission: { write: 'upstream:write', delete: 'upstream:delete' },
    columns: [
      {
        title: '平台账号',
        dataIndex: 'username',
        width: 180,
        render: (value, record) => (
          <div>
            <div>{textOf(value)}</div>
            {record.userDisplayName ? <Hint>{record.userDisplayName}</Hint> : null}
          </div>
        ),
      },
      {
        title: '上游身份源',
        dataIndex: 'providerName',
        width: 200,
        render: (value, record) => (
          <div>
            <div>{textOf(value, record.providerCode ?? '-')}</div>
            <Hint>
              {record.providerType ?? '-'}
              {record.providerId == null ? ' · 由同步链路建立' : ''}
            </Hint>
          </div>
        ),
      },
      {
        title: '上游标识',
        dataIndex: 'openId',
        width: 240,
        render: (value, record) => (
          <div>
            <div className="nx-mono" style={{ fontSize: 12, wordBreak: 'break-all' }}>
              {textOf(value)}
            </div>
            {record.unionId ? (
              <Hint>
                unionId: <span className="nx-mono">{record.unionId}</span>
              </Hint>
            ) : null}
          </div>
        ),
      },
      { title: '上游昵称', dataIndex: 'displayName', width: 140 },
      { title: '上游邮箱', dataIndex: 'email', width: 200 },
      {
        title: '绑定方式',
        dataIndex: 'bindMode',
        width: 120,
        render: (value) => BIND_MODE_TEXT[String(value ?? '')] ?? textOf(value),
      },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      {
        title: '可否解除',
        dataIndex: 'unbindable',
        width: 130,
        render: (value, record) =>
          value === false ? (
            <StatusTag value="SUSPENDED" map={{ SUSPENDED: { text: '唯一登录方式' } }} />
          ) : (
            <Hint>{textOf(record.unbindBlockReason, '可解除')}</Hint>
          ),
      },
      { title: '最近登录', dataIndex: 'lastLoginAt', width: 170, time: true },
      { title: '建立时间', dataIndex: 'createdAt', width: 170, time: true },
    ],
    filters: [
      { name: 'idpId', label: '上游身份源', type: 'select', options: idpOptions, width: 240 },
      { name: 'providerType', label: '上游类型', type: 'select', options: providerTypeOptions, width: 160 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 120 },
      {
        name: 'userId',
        label: '平台用户',
        width: 200,
        component: ({ value, onChange, width }) => (
          <PersonSelect
            value={typeof value === 'number' ? value : undefined}
            onChange={onChange}
            style={{ width }}
            placeholder="平台用户"
          />
        ),
      },
      { name: 'externalId', label: '上游标识', width: 200 },
    ],
    toolbarExtra: ({ reload }) =>
      hasPermission('upstream:write') ? <ManualLinkButton idpOptions={idpOptions} onDone={reload} /> : null,
    actions: [
      {
        key: 'disable',
        label: '停用',
        permission: 'upstream:write',
        danger: true,
        visible: (record) => record.status === 'ACTIVE',
        confirm: {
          title: '停用这条关联？',
          description: '停用后用它登录会被当场拒绝，关联记录保留，可以随时重新启用。',
        },
        run: async (record) => {
          await patch(`/api/v1/user-links/${record.id}/status`, { status: 'DISABLED' });
          toastSuccess('已停用');
        },
      },
      {
        key: 'enable',
        label: '启用',
        permission: 'upstream:write',
        visible: (record) => record.status !== 'ACTIVE',
        confirm: { title: '重新启用这条关联？', description: '启用后该上游身份又能登录对应的平台账号。' },
        run: async (record) => {
          await patch(`/api/v1/user-links/${record.id}/status`, { status: 'ACTIVE' });
          toastSuccess('已启用');
        },
      },
      {
        key: 'force-unlink',
        label: '强制解除',
        permission: 'upstream:delete',
        danger: true,
        visible: (record) => record.unbindable === false,
        confirm: {
          title: '强制解除唯一登录方式？',
          description:
            '该用户没有任何可用的口令凭据，也没有别的启用中的关联。解除之后他无法再登录这个账号，只能由管理员重置口令或重新建立关联。',
        },
        run: async (record) => {
          await upstreamApi.unlink(record.id, true);
          toastSuccess('已强制解除');
        },
      },
    ],
    detailExtra: (record) => [
      { label: '关联 ID', value: record.id },
      { label: '租户 ID', value: record.tenantId },
      { label: '用户 ID', value: record.userId },
      { label: '上游身份源 ID', value: record.providerId },
      { label: '上游编码', value: record.providerCode },
      { label: '头像地址', value: record.avatar },
      { label: '解除阻断原因', value: record.unbindBlockReason ?? '无，可以正常解除' },
      { label: '更新时间', value: record.updatedAt ? formatTime(record.updatedAt) : undefined },
      {
        label: '上游原始资料',
        value:
          profileOf(record.rawProfile) == null ? (
            '未保存'
          ) : (
            <JsonBlock value={profileOf(record.rawProfile)} maxHeight={260} />
          ),
      },
    ],
  };

  return <CrudPage<UserLink> {...config} />;
}
