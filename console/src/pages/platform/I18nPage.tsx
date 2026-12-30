import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { Button, Form, Input, Modal, Select, Upload } from 'antd';
import { DownloadOutlined, PlusOutlined, UploadOutlined } from '@ant-design/icons';
import { get, post } from '@/api/client';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { toastSuccess } from '@/store/feedback';
import { downloadFile } from '@/utils/download';
import { useSession } from '@/store/session';

interface MessageRow {
  id: number;
  tenantId?: number;
  locale?: string;
  namespace?: string;
  msgKey?: string;
  msgValue?: string;
  description?: string;
  systemBuiltin?: number;
  createdAt?: string;
  updatedAt?: string;
}

interface MessageForm {
  locale: string;
  namespace: string;
  msgKey: string;
  msgValue: string;
  description?: string;
}

const DEFAULT_NAMESPACE = 'common';

function ellipsis(value: unknown): string {
  const text = value == null ? '' : String(value);
  return text.length > 60 ? `${text.slice(0, 60)}…` : text;
}

/**
 * 国际化词条：按 locale + namespace + msgKey 唯一定位一条文案，租户级覆盖平台级。
 *
 * 后端只有 POST（按 id 或唯一键 upsert）与 DELETE，没有 PUT，
 * 所以新增与编辑都由本页的表单弹窗统一 POST，不使用 CrudPage 默认的 PUT。
 */
export default function I18nPage() {
  const { isPlatformAdmin } = useSession();
  const [form] = Form.useForm<MessageForm>();
  const [locales, setLocales] = useState<string[]>([]);
  const [editing, setEditing] = useState<{ mode: 'create' | 'edit'; record?: MessageRow } | null>(null);
  const [saving, setSaving] = useState(false);
  // CrudPage 的 reload 只在 toolbarExtra 的上下文里拿得到，存起来供自己的表单提交后刷新列表
  const reloadRef = useRef<(() => void) | null>(null);

  const reloadLocales = useCallback(async () => {
    try {
      const list = await get<string[] | undefined>('/api/v1/i18n/messages/locales');
      setLocales(list ?? []);
    } catch {
      // 拦截器已弹出错误提示，语言下拉留空不影响列表本身
    }
  }, []);

  useEffect(() => {
    void reloadLocales();
  }, [reloadLocales]);

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setSaving(true);
    try {
      await post<MessageRow>('/api/v1/i18n/messages', {
        id: editing?.record?.id ?? null,
        locale: values.locale,
        namespace: values.namespace.trim(),
        msgKey: values.msgKey.trim(),
        msgValue: values.msgValue,
        description: values.description ?? null,
      });
      toastSuccess(editing?.mode === 'edit' ? '保存成功' : '创建成功');
      setEditing(null);
      await reloadLocales();
      reloadRef.current?.();
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setSaving(false);
    }
  };

  const record = editing?.record;
  const initialValues: MessageForm =
    editing?.mode === 'edit' && record
      ? {
          locale: record.locale ?? '',
          namespace: record.namespace ?? DEFAULT_NAMESPACE,
          msgKey: record.msgKey ?? '',
          msgValue: record.msgValue ?? '',
          description: record.description ?? '',
        }
      : { locale: locales[0] ?? '', namespace: DEFAULT_NAMESPACE, msgKey: '', msgValue: '', description: '' };

  /**
   * 打开弹窗时把表单 store 对齐到本次应该有的值。
   *
   * <p>刻意不给 {@code <Form initialValues>}：FormStore 由 useForm() 持有、存在于本组件中，Modal 的
   * destroyOnHidden 只销毁 {@code <Form>} 而不销毁它，rc-field-form 的 destroyForm 也只清 store、
   * 从不清 initialValues。而 rc-dialog 重开弹窗时 animatedVisible 由 useEffect 在渲染**之后**才
   * 置位（DialogWrap 在此之前直接 return null），因此 {@code <Form>} 比本 effect 晚一个 commit
   * 挂载：本 effect 先 resetFields() 把 store 填成**上一次**的 initialValues，随后挂载执行的
   * merge(新值, store) 又让旧 store 覆盖新值，表现为「编辑某条词条 → 关闭 → 点新增」时新增
   * 窗口中是上一条的语言、命名空间与文案，点击保存会把它们写入一条新建的词条。</p>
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

  // 平台内置文案（tenant_id=0 且 system_builtin=1）只有平台管理员能改，租户管理员要改就新增一条同键覆盖
  const builtinLocked = (row: MessageRow) =>
    !isPlatformAdmin && row.tenantId === 0 && row.systemBuiltin === 1;

  const config: CrudConfig<MessageRow> = {
    title: '国际化词条',
    description: '登录门户与控制台的多语言文案，按 namespace 分组，租户级词条覆盖平台内置词条',
    api: '/api/v1/i18n/messages',
    permission: { delete: 'i18n:delete' },
    columns: [
      { title: '语言', dataIndex: 'locale', width: 100, mono: true },
      { title: '命名空间', dataIndex: 'namespace', width: 130, mono: true },
      { title: '词条键', dataIndex: 'msgKey', width: 260, mono: true },
      {
        title: '文案',
        dataIndex: 'msgValue',
        width: 300,
        render: (value) => {
          const text = value == null ? '' : String(value);
          if (text === '') {
            return <span className="nx-faint">-</span>;
          }
          return <span title={text}>{ellipsis(value)}</span>;
        },
      },
      { title: '说明', dataIndex: 'description', width: 200 },
      {
        title: '平台内置',
        dataIndex: 'systemBuiltin',
        width: 90,
        render: (value) => (Number(value) === 1 ? '是' : '否'),
      },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      {
        name: 'locale',
        label: '语言',
        type: 'select',
        width: 140,
        options: locales.map((locale) => ({ label: locale, value: locale })),
      },
      { name: 'namespace', label: '命名空间', width: 160 },
    ],
    actions: [
      {
        key: 'edit',
        label: '编辑',
        permission: 'i18n:write',
        visible: (row) => !builtinLocked(row),
        run: (row) => {
          setEditing({ mode: 'edit', record: row });
        },
      },
    ],
    toolbarExtra: (context) => {
      reloadRef.current = context.reload;
      const canWrite = context.hasPermission('i18n:write');
      return (
        <>
          {canWrite ? (
            <Upload
              accept=".json,.csv,application/json,text/csv"
              showUploadList={false}
              customRequest={async ({ file, onSuccess, onError }) => {
                const picked = file as File;
                try {
                  const content = await picked.text();
                  const format = picked.name.toLowerCase().endsWith('.csv') ? 'csv' : 'json';
                  const count = await post<number | undefined>('/api/v1/i18n/messages/import', {
                    format,
                    content,
                  });
                  toastSuccess(`导入完成，共写入 ${count ?? 0} 条`);
                  onSuccess?.(count);
                  await reloadLocales();
                  context.reload();
                } catch (error) {
                  onError?.(error instanceof Error ? error : new Error('导入失败'));
                }
              }}
            >
              <Button icon={<UploadOutlined />}>导入 JSON/CSV</Button>
            </Upload>
          ) : null}
          <Button
            icon={<DownloadOutlined />}
            onClick={() =>
              void downloadFile('/api/v1/i18n/messages/export.csv', undefined, 'i18n-messages.csv').catch(() => {
                // 拦截器已提示失败原因
              })
            }
          >
            导出 CSV
          </Button>
          {canWrite ? (
            <Button type="primary" icon={<PlusOutlined />} onClick={() => setEditing({ mode: 'create' })}>
              新增
            </Button>
          ) : null}
        </>
      );
    },
    detailExtra: (row) => [
      { label: '词条 ID', value: row.id },
      { label: '所属租户 ID', value: row.tenantId },
      { label: '完整文案', value: row.msgValue },
      { label: '创建时间', value: row.createdAt },
    ],
  };

  return (
    <>
      <CrudPage<MessageRow> {...config} />
      <Modal
        title={editing?.mode === 'edit' ? '编辑词条' : '新增词条'}
        open={editing !== null}
        onCancel={() => setEditing(null)}
        onOk={() => void submit()}
        confirmLoading={saving}
        okText="保存"
        cancelText="取消"
        width={640}
        destroyOnHidden
        mask={{ closable: false }}
      >
        {/* 不给 initialValues：FormStore 自己会存一份，而 destroyForm 清 store 时不清它，
            留着就会在下次打开时被 merge 回来（详见上面 useLayoutEffect 的说明）。
            值统一由那个 effect 用 setFieldsValue 写入。关闭时那次 resetFields 负责清空 store。 */}
        <Form form={form} layout="vertical">
          <Form.Item
            name="locale"
            label="语言"
            rules={[{ required: true, message: '请选择语言' }]}
            tooltip="可选语言由后端已有词条动态汇总"
          >
            <Select
              options={locales.map((locale) => ({ label: locale, value: locale }))}
              placeholder="选择语言"
            />
          </Form.Item>
          <Form.Item
            name="namespace"
            label="命名空间"
            rules={[{ required: true, message: '请填写命名空间' }]}
            tooltip="前端按 namespace 批量取词，缺省为 common"
          >
            <Input placeholder={DEFAULT_NAMESPACE} />
          </Form.Item>
          <Form.Item
            name="msgKey"
            label="词条键"
            rules={[{ required: true, message: '请填写词条键' }]}
            tooltip="同一语言 + 命名空间下唯一，重复提交会覆盖已有词条"
          >
            <Input className="nx-mono" placeholder="login.title" />
          </Form.Item>
          <Form.Item name="msgValue" label="文案" rules={[{ required: true, message: '请填写文案' }]}>
            <Input.TextArea rows={3} />
          </Form.Item>
          <Form.Item name="description" label="说明">
            <Input.TextArea rows={2} placeholder="给译者看的上下文说明" />
          </Form.Item>
        </Form>
      </Modal>
    </>
  );
}
