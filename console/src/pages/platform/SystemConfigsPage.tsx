import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { AutoComplete, Button, Form, Input, Modal, Select, Switch } from 'antd';
import { PlusOutlined } from '@ant-design/icons';
import { get, post } from '@/api/client';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';

interface ConfigRow {
  id: number;
  tenantId?: number;
  configGroup?: string;
  configKey?: string;
  configValue?: string;
  valueType?: string;
  encrypted?: number;
  description?: string;
  editable?: number;
  visibleInUi?: number;
  version?: number;
  updatedBy?: string;
  updatedAt?: string;
}

interface ConfigForm {
  configGroup: string;
  configKey: string;
  configValue?: string;
  valueType: string;
  encrypted: boolean;
  description?: string;
  editable: boolean;
  visibleInUi: boolean;
}

const VALUE_TYPE_OPTIONS = [
  { label: 'STRING（字符串）', value: 'STRING' },
  { label: 'NUMBER（数值）', value: 'NUMBER' },
  { label: 'BOOLEAN（布尔）', value: 'BOOLEAN' },
  { label: 'JSON（对象）', value: 'JSON' },
  { label: 'SECRET（密文，落库前加密）', value: 'SECRET' },
];

const EMPTY_FORM: ConfigForm = {
  configGroup: '',
  configKey: '',
  configValue: '',
  valueType: 'STRING',
  encrypted: false,
  description: '',
  editable: true,
  visibleInUi: true,
};

function flag(value: unknown): string {
  return Number(value) === 1 ? '是' : '否';
}

/**
 * 系统配置：键值形式的平台/租户级参数，租户级覆盖平台级。
 *
 * 后端只有 POST（带 id 即覆盖、不带 id 即新建）与 DELETE，没有 PUT，
 * 所以 CrudPage 自带的"编辑走 PUT"在这里会 405。改成不给 CrudPage 传 fields，
 * 由本页自己持有表单弹窗，新增与编辑统一 POST。
 */
export default function SystemConfigsPage() {
  const { isPlatformAdmin } = useSession();
  const [form] = Form.useForm<ConfigForm>();
  const [groups, setGroups] = useState<string[]>([]);
  const [editing, setEditing] = useState<{ mode: 'create' | 'edit'; record?: ConfigRow } | null>(null);
  const [saving, setSaving] = useState(false);
  // CrudPage 的 reload 只在 toolbarExtra 的上下文里拿得到，存起来供自己的表单提交后刷新列表
  const reloadRef = useRef<(() => void) | null>(null);

  const reloadGroups = useCallback(async () => {
    try {
      const list = await get<string[] | undefined>('/api/v1/system-configs/groups');
      setGroups(list ?? []);
    } catch {
      // 拦截器已弹出错误提示，分组下拉留空不影响列表本身
    }
  }, []);

  useEffect(() => {
    void reloadGroups();
  }, [reloadGroups]);

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setSaving(true);
    try {
      await post<ConfigRow>('/api/v1/system-configs', {
        id: editing?.record?.id ?? null,
        configGroup: values.configGroup.trim(),
        configKey: values.configKey.trim(),
        configValue: values.configValue ?? null,
        valueType: values.valueType,
        // 后端这三个开关是 Integer 0/1，不是 boolean
        encrypted: values.encrypted ? 1 : 0,
        description: values.description ?? null,
        editable: values.editable ? 1 : 0,
        visibleInUi: values.visibleInUi ? 1 : 0,
      });
      toastSuccess(editing?.mode === 'edit' ? '保存成功' : '创建成功');
      setEditing(null);
      await reloadGroups();
      reloadRef.current?.();
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setSaving(false);
    }
  };

  const record = editing?.record;
  const initialValues: ConfigForm =
    editing?.mode === 'edit' && record
      ? {
          configGroup: record.configGroup ?? '',
          configKey: record.configKey ?? '',
          configValue: record.configValue ?? '',
          valueType: record.valueType ?? 'STRING',
          encrypted: record.encrypted === 1,
          description: record.description ?? '',
          editable: record.editable !== 0,
          visibleInUi: record.visibleInUi !== 0,
        }
      : EMPTY_FORM;

  /**
   * 打开弹窗时把表单 store 对齐到本次应该有的值。
   *
   * <p>刻意不给 {@code <Form initialValues>}：FormStore 由 useForm() 持有、存在于本组件中，Modal 的
   * destroyOnHidden 只销毁 {@code <Form>} 而不销毁它，rc-field-form 的 destroyForm 也只清 store、
   * 从不清 initialValues。而 rc-dialog 重开弹窗时 animatedVisible 由 useEffect 在渲染**之后**才
   * 置位（DialogWrap 在此之前直接 return null），因此 {@code <Form>} 比本 effect 晚一个 commit
   * 挂载：本 effect 先 resetFields() 把 store 填成**上一次**的 initialValues，随后挂载执行的
   * merge(新值, store) 又让旧 store 覆盖新值，表现为「编辑某条配置 → 关闭 → 点新增」时新增
   * 窗口中是上一条的分组、键与值，点击保存会把它们写入一条新建的配置。加密项尤其危险：上一条的
   * ****** 占位符会被当作新配置的密文原样提交。</p>
   *
   * <p>让 FormStore 的 initialValues 恒为 {}、本次的值一律用 setFieldsValue 显式写入后，结果与
   * 挂载时序无关。同时清除上次提交失败留下的校验红字。用 useLayoutEffect 而非 useEffect：
   * 后者在绘制后才执行，会闪现一帧旧数据。editing 引用变化同样会触发这里，因此在关闭动画未结束、
   * Form 尚未卸载时切换到另一行也能对齐。</p>
   */
  useLayoutEffect(() => {
    if (editing) {
      form.resetFields();
      form.setFieldsValue(initialValues);
    }
  }, [editing, form]);

  const config: CrudConfig<ConfigRow> = {
    title: '系统配置',
    description:
      '键值形式的运行参数，租户级覆盖平台级；加密项的值以 ****** 返回，保存时保持 ****** 即沿用原密文',
    api: '/api/v1/system-configs',
    permission: { delete: 'system:delete' },
    columns: [
      { title: '分组', dataIndex: 'configGroup', width: 140, mono: true },
      { title: '配置键', dataIndex: 'configKey', width: 240, mono: true },
      {
        title: '配置值',
        dataIndex: 'configValue',
        width: 280,
        render: (value) => {
          const text = value == null ? '' : String(value);
          if (text === '') {
            return <span className="nx-faint">-</span>;
          }
          return (
            <span className="nx-mono" title={text}>
              {text.length > 60 ? `${text.slice(0, 60)}…` : text}
            </span>
          );
        },
      },
      { title: '值类型', dataIndex: 'valueType', width: 100 },
      { title: '加密', dataIndex: 'encrypted', width: 70, render: flag },
      { title: '可修改', dataIndex: 'editable', width: 80, render: flag },
      { title: '界面可见', dataIndex: 'visibleInUi', width: 90, render: flag },
      { title: '版本', dataIndex: 'version', width: 70 },
      { title: '更新人', dataIndex: 'updatedBy', width: 130 },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      {
        name: 'group',
        label: '分组',
        type: 'select',
        width: 180,
        options: groups.map((group) => ({ label: group, value: group })),
      },
    ],
    actions: [
      {
        key: 'edit',
        label: '编辑',
        permission: 'system:write',
        visible: (row) => isPlatformAdmin || row.editable !== 0,
        run: (row) => {
          setEditing({ mode: 'edit', record: row });
        },
      },
    ],
    toolbarExtra: (context) => {
      reloadRef.current = context.reload;
      return context.hasPermission('system:write') ? (
        <Button type="primary" icon={<PlusOutlined />} onClick={() => setEditing({ mode: 'create' })}>
          新增
        </Button>
      ) : null;
    },
    detailExtra: (row) => [
      { label: '配置 ID', value: row.id },
      { label: '所属租户 ID', value: row.tenantId },
      { label: '完整配置值', value: row.configValue },
      { label: '说明', value: row.description },
    ],
  };

  return (
    <>
      <CrudPage<ConfigRow> {...config} />
      <Modal
        title={editing?.mode === 'edit' ? '编辑配置' : '新增配置'}
        open={editing !== null}
        onCancel={() => setEditing(null)}
        onOk={() => void submit()}
        confirmLoading={saving}
        okText="保存"
        cancelText="取消"
        width={680}
        destroyOnHidden
        mask={{ closable: false }}
      >
        {/* 不给 initialValues：FormStore 自己会存一份，而 destroyForm 清 store 时不清它，
            留着就会在下次打开时被 merge 回来（详见上面 useLayoutEffect 的说明）。
            值统一由那个 effect 用 setFieldsValue 写入。加密项的明文由关闭时那次
            resetFields 清掉；不挂 clearOnDestroy，它会被 StrictMode 的模拟卸载
            连带清掉刚回填的值（见 useEditorForm 说明）。 */}
        <Form form={form} layout="vertical">
          <Form.Item
            name="configGroup"
            label="分组"
            rules={[{ required: true, message: '请填写分组' }]}
            tooltip="同组配置在筛选下拉里归到一起，分组名由后端已有配置动态汇总"
          >
            <AutoComplete
              options={groups.map((group) => ({ value: group }))}
              placeholder="如 mail / login / security"
            />
          </Form.Item>
          <Form.Item
            name="configKey"
            label="配置键"
            rules={[{ required: true, message: '请填写配置键' }]}
            tooltip="同一租户下唯一，代码按 key 读取"
          >
            <Input placeholder="如 mail.smtp.host" />
          </Form.Item>
          <Form.Item
            name="configValue"
            label="配置值"
            tooltip="值类型选 SECRET 或勾选加密后落库前加密；编辑加密项时保持 ****** 表示不改动原密文"
          >
            <Input.TextArea rows={4} className="nx-mono" />
          </Form.Item>
          <Form.Item name="valueType" label="值类型">
            <Select options={VALUE_TYPE_OPTIONS} />
          </Form.Item>
          <Form.Item name="encrypted" label="加密存储" valuePropName="checked">
            <Switch />
          </Form.Item>
          <Form.Item name="editable" label="允许修改" valuePropName="checked" tooltip="关闭后只有平台管理员能改或删该项">
            <Switch />
          </Form.Item>
          <Form.Item name="visibleInUi" label="界面可见" valuePropName="checked">
            <Switch />
          </Form.Item>
          <Form.Item name="description" label="说明">
            <Input.TextArea rows={2} />
          </Form.Item>
        </Form>
      </Modal>
    </>
  );
}
