import { useState } from 'react';
import { Form, Input, Modal, Space, Switch } from 'antd';
import { post } from '@/api/client';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { Hint } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';

interface AttrSchemaRow {
  id: number;
  fieldKey?: string;
  fieldLabel?: string;
  fieldType?: string;
  enumOptions?: string[];
  required?: boolean;
  uniqueField?: boolean;
  masked?: boolean;
  editableByUser?: boolean;
  showInProfile?: boolean;
  showOnRegister?: boolean;
  sortNo?: number;
  validationRegex?: string;
  status?: string;
  createdAt?: string;
}

const TYPE_OPTIONS = [
  { label: '文本 STRING', value: 'STRING' },
  { label: '数字 NUMBER', value: 'NUMBER' },
  { label: '布尔 BOOLEAN', value: 'BOOLEAN' },
  { label: '日期 DATE', value: 'DATE' },
  { label: '枚举 ENUM', value: 'ENUM' },
  { label: 'JSON', value: 'JSON' },
];

const fields: CrudField[] = [
  {
    name: 'fieldKey',
    label: '字段标识',
    required: true,
    readonlyOnEdit: true,
    placeholder: 'cost_center',
    tooltip: '小写字母开头，只允许小写字母、数字与下划线，最长 64 位；用户数据按该标识存值，创建后不可修改',
  },
  { name: 'fieldLabel', label: '字段名称', required: true, placeholder: '成本中心' },
  { name: 'fieldType', label: '字段类型', type: 'select', options: TYPE_OPTIONS, required: true, initialValue: 'STRING' },
  { name: 'sortNo', label: '排序号', type: 'number', initialValue: 0, tooltip: '数值越小越靠前，默认 0' },
  {
    name: 'enumOptions',
    label: '枚举可选值',
    span: 24,
    placeholder: '研发,市场,财务',
    tooltip: '仅 ENUM 类型使用且不能为空，多个可选值用英文逗号分隔；其他类型忽略该项',
  },
  { name: 'required', label: '必填', type: 'switch', initialValue: false },
  { name: 'uniqueField', label: '租户内唯一', type: 'switch', initialValue: false },
  { name: 'masked', label: '脱敏展示', type: 'switch', initialValue: false, tooltip: '身份证、银行卡这类敏感字段建议开启' },
  { name: 'editableByUser', label: '用户可自改', type: 'switch', initialValue: true },
  { name: 'showInProfile', label: '资料页展示', type: 'switch', initialValue: true },
  { name: 'showOnRegister', label: '注册页展示', type: 'switch', initialValue: false },
  {
    name: 'validationRegex',
    label: '校验正则',
    span: 24,
    placeholder: '^\\d{6}$',
    tooltip: 'Java 正则语法，保存时先编译校验；留空表示不做格式校验',
  },
];

/**
 * 自定义属性：用户扩展字段的 Schema 定义。
 *
 * <p>列表默认只返回启用中的字段（后端默认行为），停用的字段需通过「包含已停用」开关带回。
 * 缺少该开关与状态列时，一行被改为 DISABLED（脚本、同步、历史数据）后，
 * 该字段在控制台中既不可见也无法恢复。</p>
 *
 * <p>停用与恢复不通过编辑表单：这是两个有后果的动作，后端需把「字段编码、前后状态、原因」写入审计，
 * 而编辑保存路径没有原因项，也不应因修改描述而同时改变字段的可见性。
 * 因此采用状态列 + 一对互斥动作，动作中先采集原因再提交。</p>
 */
export default function AttrSchemasPage() {
  const [includeDisabled, setIncludeDisabled] = useState(false);
  const [flow, setFlow] = useState<StatusFlow | null>(null);

  /**
   * 打开确认弹窗，并让动作的 Promise 挂到弹窗关闭为止。
   *
   * <p>CrudPage 会 await 动作返回值、然后自行重新拉取列表，因此这里不能直接返回：
   * 弹窗仍开启时刷新列表，用户会误认为该行已被删除。</p>
   */
  const ask = (record: AttrSchemaRow, next: 'ACTIVE' | 'DISABLED') =>
    new Promise<void>((settle) => setFlow({ record, next, settle }));

  const closeFlow = () => {
    flow?.settle();
    setFlow(null);
  };

  const config: CrudConfig<AttrSchemaRow> = {
    title: '自定义属性',
    description: '定义用户可扩展字段的标识、类型与校验规则',
    api: '/api/v1/user-attr-schemas',
    permission: { write: 'attr:write', delete: 'attr:delete' },
    paged: false,
    searchable: false,
    createText: '新增字段',
    // 传 false 而不是删键：外置条件采用浅合并，删键等于「该项不修改」，关闭开关后旧值会持续留在查询中
    externalQuery: { includeDisabled },
    toolbarExtra: () => (
      <Space size={6} style={{ marginRight: 8 }}>
        <Switch size="small" checked={includeDisabled} onChange={setIncludeDisabled} />
        <span style={{ fontSize: 13 }}>包含已停用</span>
      </Space>
    ),
    columns: [
      { title: '字段标识', dataIndex: 'fieldKey', width: 180, mono: true },
      { title: '字段名称', dataIndex: 'fieldLabel', width: 160 },
      { title: '类型', dataIndex: 'fieldType', width: 100 },
      { title: '状态', dataIndex: 'status', width: 100, status: true },
      { title: '可选值', dataIndex: 'enumOptions', width: 220 },
      { title: '必填', dataIndex: 'required', width: 70 },
      { title: '唯一', dataIndex: 'uniqueField', width: 70 },
      { title: '脱敏', dataIndex: 'masked', width: 70 },
      { title: '用户可自改', dataIndex: 'editableByUser', width: 110 },
      { title: '资料页', dataIndex: 'showInProfile', width: 90 },
      { title: '注册页', dataIndex: 'showOnRegister', width: 90 },
      { title: '排序', dataIndex: 'sortNo', width: 70 },
      { title: '创建时间', dataIndex: 'createdAt', width: 170, time: true },
    ],
    actions: [
      {
        key: 'disable',
        label: '停用',
        permission: 'attr:write',
        danger: true,
        visible: (record) => record.status !== 'DISABLED',
        run: (record) => ask(record, 'DISABLED'),
      },
      {
        key: 'enable',
        label: '恢复',
        permission: 'attr:write',
        visible: (record) => record.status === 'DISABLED',
        run: (record) => ask(record, 'ACTIVE'),
      },
    ],
    fields,
    toFormValue: (record) => ({ ...record, enumOptions: (record.enumOptions ?? []).join(',') }),
    transform: (values) => {
      const body: Record<string, unknown> = { ...values };
      // 状态不随表单提交：后端只接受 /status 路径，PUT 夹带状态变更会被直接拒绝
      delete body.status;
      if (String(body.fieldType ?? '').toUpperCase() === 'ENUM') {
        const raw = typeof body.enumOptions === 'string' ? body.enumOptions : '';
        body.enumOptions = raw
          .split(',')
          .map((item) => item.trim())
          .filter((item) => item !== '');
      } else {
        delete body.enumOptions;
      }
      if (typeof body.validationRegex === 'string' && body.validationRegex.trim() === '') {
        body.validationRegex = null;
      }
      return body;
    },
    detailExtra: (record) => [
      { label: '字段 ID', value: record.id },
      {
        label: '校验正则',
        value: record.validationRegex ? <span className="nx-mono">{record.validationRegex}</span> : undefined,
      },
    ],
  };

  return (
    <>
      <CrudPage<AttrSchemaRow> {...config} />
      <StatusModal flow={flow} onClose={closeFlow} />
    </>
  );
}

/** 一次停用 / 恢复。`settle` 是动作那条 Promise 的收尾，弹窗关掉才让它继续。 */
interface StatusFlow {
  record: AttrSchemaRow;
  next: 'ACTIVE' | 'DISABLED';
  settle: () => void;
}

/** 停用 / 恢复确认弹窗：原因是必填项，它会原样进审计明细。 */
function StatusModal({ flow, onClose }: { flow: StatusFlow | null; onClose: () => void }) {
  const [form] = Form.useForm<{ reason?: string }>();
  const [busy, setBusy] = useState(false);
  const disabling = flow?.next === 'DISABLED';
  const label = disabling ? '停用' : '恢复';

  const submit = async () => {
    if (!flow) {
      return;
    }
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setBusy(true);
    try {
      await post<void>(`/api/v1/user-attr-schemas/${flow.record.id}/status`, {
        status: flow.next,
        reason: values.reason?.trim(),
      });
      toastSuccess(`已${label}`);
      onClose();
    } catch {
      // 拦截器已提示，留在弹窗里让用户改完重试
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={flow !== null}
      title={`${label}字段 · ${flow?.record.fieldLabel ?? flow?.record.fieldKey ?? ''}`}
      okText={`确认${label}`}
      cancelText="取消"
      okButtonProps={{ danger: disabling }}
      confirmLoading={busy}
      onOk={() => void submit()}
      onCancel={onClose}
      width={520}
      destroyOnHidden
      mask={{ closable: false }}
    >
      <div style={{ marginBottom: 14 }}>
        <Hint>
          {disabling
            ? '停用后该字段从新建 / 编辑表单与接口里消失，用户已经存下的历史值仍然保留，随时可以恢复。'
            : '恢复后该字段重新出现在表单与接口里，用户此前存入的历史值保持不变。'}
        </Hint>
      </div>
      <Form form={form} layout="vertical" preserve={false}>
        <Form.Item
          name="reason"
          label={`${label}原因`}
          rules={[{ required: true, message: `请填写${label}原因` }, { max: 200, message: '原因不能超过 200 字' }]}
        >
          <Input.TextArea rows={3} maxLength={200} showCount placeholder={disabling ? '为什么冻结这个字段' : '为什么恢复这个字段'} />
        </Form.Item>
      </Form>
    </Modal>
  );
}
