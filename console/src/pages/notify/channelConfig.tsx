import { useLayoutEffect, useState, type ReactNode } from 'react';
import { Button, Col, Form, Input, InputNumber, Modal, Row, Select, Switch } from 'antd';
import { post } from '@/api/client';
import type { CrudField } from '@/components/CrudPage';
import { ConfirmAction, Hint, JsonBlock, KeyValue, StatusTag } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';
import { jsonRule } from '@/utils/json';

/**
 * 通知与集成组内部共用的表单弹窗与执行弹窗。
 *
 * <p>这四类资源（消息模板 / 邮件通道 / 短信通道 / Webhook）后端都没有 PUT，更新语义是
 * "POST 基路径 + body 里带 id" 的 upsert。CrudPage 的编辑固定走 PUT /{id}，提交必然失败，
 * 所以这些页面一律不配 permission.write（CrudPage 因此既不渲染新增也不渲染编辑），
 * 改由此处的 UpsertModal 承担新增与编辑。</p>
 */
export type FormField = Omit<CrudField, 'tooltip' | 'visible'> & {
  /**
   * 这两个弹窗不按表单值联动（通知通道的字段无论选择什么都使用同一套），
   * 因此移除 CrudField 的函数式说明与 visible，只向页面保留一个静态字符串，
   * 避免传入函数后该函数永远不会被求值。
   */
  tooltip?: string;
  /** 开关序列化成后端 Integer 的 0/1，而不是布尔值 */
  intFlag?: boolean;
  /** textarea 行数，模板正文这类长文本需给足 */
  rows?: number;
  /** textarea 用等宽字体 */
  mono?: boolean;
};

type Values = Record<string, unknown>;

/** 模板页与发送日志页共用的通道/场景中文标签；下拉选项本身仍来自后端接口，这里只负责显示 */
export const CHANNEL_TEXT: Record<string, string> = {
  EMAIL: '邮件',
  SMS: '短信',
  INBOX: '站内信',
  WEBHOOK: 'Webhook',
};

export const SCENE_TEXT: Record<string, string> = {
  REGISTER_VERIFY: '注册验证',
  PASSWORD_RESET: '口令重置',
  MFA_CODE: 'MFA 验证码',
  MAGIC_LINK: '魔法链接',
  PERMISSION_CHANGE: '权限变更告知',
  ACCESS_REVIEW: '访问审查催办',
  ANOMALY_LOGIN: '异常登录',
  ALERT: '告警通知',
  DELEGATION: '委托授权',
  WELCOME: '欢迎',
  NOTIFY: '通用通知',
};

/** 编码 → "中文（编码）"，字典里没有的编码原样展示，避免后端新增枚举时页面显示空白 */
export function labelOf(code?: string | null, text?: Record<string, string>): string {
  if (!code) {
    return '-';
  }
  const label = text?.[code];
  return label ? `${label}（${code}）` : code;
}

function controlOf(field: FormField, isEdit: boolean) {
  if (field.component) {
    return field.component;
  }
  const disabled = isEdit && field.readonlyOnEdit;
  switch (field.type) {
    case 'textarea':
      return (
        <Input.TextArea
          rows={field.rows ?? 4}
          className={field.mono ? 'nx-mono' : undefined}
          disabled={disabled}
          placeholder={field.placeholder}
        />
      );
    case 'json':
      return (
        <Input.TextArea rows={field.rows ?? 6} className="nx-mono" disabled={disabled} placeholder={field.placeholder} />
      );
    case 'password':
      return <Input.Password autoComplete="new-password" disabled={disabled} placeholder={field.placeholder} />;
    case 'number':
      return <InputNumber style={{ width: '100%' }} disabled={disabled} placeholder={field.placeholder} />;
    case 'switch':
      return <Switch disabled={disabled} />;
    case 'select':
      return (
        <Select
          allowClear
          showSearch
          optionFilterProp="label"
          options={field.options}
          disabled={disabled}
          placeholder={field.placeholder}
        />
      );
    case 'multiselect':
      return (
        <Select
          mode="tags"
          allowClear
          showSearch
          optionFilterProp="label"
          tokenSeparators={[',']}
          options={field.options}
          disabled={disabled}
          placeholder={field.placeholder}
        />
      );
    default:
      return <Input allowClear disabled={disabled} placeholder={field.placeholder} />;
  }
}

function rulesOf(field: FormField) {
  const rules: { required?: boolean; message?: string; validator?: (_rule: unknown, value: unknown) => Promise<void> }[] =
    [];
  if (field.required) {
    rules.push({ required: true, message: `请填写${field.label}` });
  }
  if (field.type === 'json') {
    rules.push(jsonRule(field.label, field.jsonShape));
  }
  return rules;
}

/**
 * 记录 → 表单初值。
 *
 * password 字段刻意不回填：后端 VO 返回的是 ****** 占位符而不是密文，回填进去用户一提交
 * 就会把占位符当成新密钥覆盖真实值。留空即"不修改"。
 */
export function initialValuesOf(record: Values | null | undefined, fields: FormField[]): Values {
  const values: Values = {};
  for (const field of fields) {
    const raw = record == null ? undefined : record[field.name];
    if (field.type === 'password') {
      continue;
    }
    if (raw === undefined || raw === null) {
      if (field.initialValue !== undefined) {
        values[field.name] = field.initialValue;
      }
      continue;
    }
    if (field.type === 'json') {
      values[field.name] = typeof raw === 'string' ? raw : JSON.stringify(raw, null, 2);
    } else if (field.type === 'switch') {
      // 后端普遍用 0/1 存布尔
      values[field.name] = raw === true || raw === 1 || raw === '1';
    } else if (field.type === 'multiselect') {
      values[field.name] = Array.isArray(raw) ? raw : String(raw).split(',').filter((part) => part !== '');
    } else {
      values[field.name] = raw;
    }
  }
  return values;
}

/** 表单值 → 请求体。JSON 解析失败返回 null，由调用方中止提交。 */
export function payloadOf(values: Values, fields: FormField[]): Values | null {
  const body: Values = {};
  for (const field of fields) {
    const raw = values[field.name];
    if (field.type === 'json') {
      if (typeof raw !== 'string' || raw.trim() === '') {
        body[field.name] = null;
        continue;
      }
      try {
        body[field.name] = JSON.parse(raw);
      } catch {
        return null;
      }
      continue;
    }
    if (field.type === 'switch') {
      body[field.name] = field.intFlag ? (raw === true ? 1 : 0) : raw === true;
      continue;
    }
    if (field.type === 'multiselect') {
      body[field.name] = Array.isArray(raw) ? raw.join(',') : (raw ?? '');
      continue;
    }
    if (field.type === 'password') {
      // 留空表示不修改，直接不出现在请求体里
      if (typeof raw !== 'string' || raw.trim() === '') {
        continue;
      }
      body[field.name] = raw;
      continue;
    }
    body[field.name] = raw === undefined || raw === '' ? null : raw;
  }
  return body;
}

export interface UpsertModalProps {
  open: boolean;
  api: string;
  title?: string;
  fields: FormField[];
  /** null / undefined 表示新增，否则为编辑，提交时把 id 放进 body */
  record?: object | null;
  width?: number;
  transform?: (body: Values, mode: 'create' | 'edit') => Values;
  onClose: () => void;
  onSaved: () => void;
}

/** 新增/编辑弹窗：统一 POST 到基路径，编辑时在 body 里带上 id 走后端 upsert。 */
export function UpsertModal({
  open,
  api,
  title,
  fields,
  record,
  width = 760,
  transform,
  onClose,
  onSaved,
}: UpsertModalProps) {
  const [form] = Form.useForm<Values>();
  const [saving, setSaving] = useState(false);
  const source = (record ?? null) as Values | null;
  const editing = source !== null;

  /**
   * 弹窗打开时把表单 store 对齐到本次应该有的值。
   *
   * <p>不能靠 {@code <Form initialValues>} 传记录值。
   * rc-dialog 的 DialogWrap 在 {@code destroyOnClose && !animatedVisible} 时直接 return null，
   * 而 {@code animatedVisible} 是由一个 useEffect 在渲染**之后**才置 true 的（DialogWrap.js:42-50），
   * 所以重开弹窗时 {@code <Form>} 会比本 effect 晚一个 commit 才挂载。此刻 FormStore 里的
   * {@code initialValues} 还是上一条记录的值（{@code destroyForm(clearOnDestroy)} 只
   * {@code updateStore({})}，从不清 {@code initialValues}），于是 {@code resetFields()} 把旧记录填了回来；
   * 紧接着 {@code <Form>} 挂载执行 {@code setInitialValues(新值, init=true)}，做的是
   * {@code merge(新值, store)} —— 旧 store 会覆盖新值。表现为「编辑通道 A → 关闭 → 编辑通道 B」
   * 时 B 的弹窗里是 A 的账号与地址，此时点保存就把 A 的配置写进了 B 的 id。</p>
   *
   * <p>所以这里让 FormStore 的 initialValues 恒为空对象，本次的值一律用 setFieldsValue 显式写入。
   * 这样 resetFields() 无论跑在挂载前还是挂载后都只会得到空 store，挂载时那次
   * {@code merge({}, store)} 也不可能把旧数据带回来 —— 结果与挂载时序无关。</p>
   *
   * <p>对密钥字段是安全的：initialValuesOf 刻意不回填 password（后端只给 ****** 占位符），
   * 所以这里写入之后密钥仍是空，而空即"不修改"、payloadOf 会把这个键整个删掉。
   * 反过来它还堵住了另一个洞 —— 上一次打开时手输的明文密钥不会再残留到下一次打开。</p>
   *
   * <p>用 useLayoutEffect 而非 useEffect：后者在绘制后才跑，会闪一帧旧数据。
   * source 与 fields 故意不入依赖：调用方每次渲染都可能给出新的对象引用，把它们放进来会让本
   * effect 反复重跑，用户正在输入的内容会被 resetFields 清除（保存时 setSaving(true) 就触发一次
   * 重渲染）。open 翻成 true 那一帧的闭包里已经是本次的记录。</p>
   */
  useLayoutEffect(() => {
    if (open) {
      form.resetFields();
      // setFieldsValue 的形参是 RecursivePartial<T>，索引签名要求 {} | undefined；
      // 而 Values 的值直接来自后端记录，类型上只能是 unknown，在这一个调用点做窄化断言。
      form.setFieldsValue(
        initialValuesOf(source, fields) as Parameters<typeof form.setFieldsValue>[0],
      );
    }
  }, [open, form]);

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    const payload = payloadOf(values, fields);
    if (!payload) {
      return;
    }
    const body: Values = { ...payload };
    if (editing && source?.id != null) {
      body.id = source.id;
    }
    setSaving(true);
    try {
      await post(api, transform ? transform(body, editing ? 'edit' : 'create') : body);
      toastSuccess(editing ? '保存成功' : '创建成功');
      onSaved();
      onClose();
    } catch {
      // 拦截器已提示，保留表单内容让用户改完重试
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      title={title ?? (editing ? '编辑' : '新增')}
      open={open}
      onCancel={onClose}
      onOk={() => void submit()}
      confirmLoading={saving}
      okText="保存"
      cancelText="取消"
      width={width}
      destroyOnHidden
      mask={{ closable: false }}
    >
      {/* 不给 initialValues：FormStore 自己会存一份，且 destroyForm 清 store 时不清它，
          留着就会在下次打开时被 merge 回来（详见上面 useLayoutEffect 的说明）。
          值统一由那个 effect 用 setFieldsValue 写入。
          不挂 clearOnDestroy：StrictMode 会把首次挂载演成 mount → unmount → mount，
          那次模拟卸载正好在回填之后，把整份记录清成空 store（见 useEditorForm 说明）。
          SMTP 口令、短信 AccessKey、签名密钥这类明文由关闭时那次 resetFields 清掉。 */}
      <Form form={form} layout="vertical">
        <Row gutter={16}>
          {fields
            .filter((field) => (editing ? field.mode !== 'create' : field.mode !== 'edit'))
            .map((field) => (
              <Col span={field.span ?? 12} key={field.name}>
                <Form.Item
                  name={field.name}
                  label={field.label}
                  tooltip={field.tooltip}
                  valuePropName={field.type === 'switch' ? 'checked' : 'value'}
                  rules={rulesOf(field)}
                >
                  {controlOf(field, editing)}
                </Form.Item>
              </Col>
            ))}
        </Row>
      </Form>
    </Modal>
  );
}

export interface RunModalProps {
  open: boolean;
  title: ReactNode;
  api: string;
  fields: FormField[];
  description?: ReactNode;
  okText?: string;
  width?: number;
  initialValues?: Values;
  /** 会对外部世界产生副作用的操作必须给，弹窗底部按钮因此变成二次确认 */
  confirm?: { title: ReactNode; description?: ReactNode };
  transform?: (body: Values) => Values;
  /** 成功时的结果渲染，缺省直接展示原始 JSON */
  renderResult?: (result: unknown) => ReactNode;
  onClose: () => void;
  /** 提交成功后回调，用于刷新列表 */
  onSubmitted?: () => void;
}

/**
 * 单次执行型操作弹窗：预览、测试发送、测试投递均使用它。
 *
 * 错误用 silent 请求自己接住并原样展示在结果区，不再弹全局提示 —— 通道测试失败时
 * 运维需要看到的是服务商返回的 errorCode / errorMessage 全文，而不是一闪而过的 toast。
 */
export function RunModal({
  open,
  title,
  api,
  fields,
  description,
  okText = '执行',
  width = 720,
  initialValues,
  confirm,
  transform,
  renderResult,
  onClose,
  onSubmitted,
}: RunModalProps) {
  const [form] = Form.useForm<Values>();
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; value: unknown } | null>(null);

  const close = () => {
    setResult(null);
    onClose();
  };

  const run = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    const payload = payloadOf(values, fields);
    if (!payload) {
      return;
    }
    setRunning(true);
    try {
      const data = await post<unknown>(api, transform ? transform(payload) : payload, { silent: true });
      setResult({ ok: true, value: data });
      onSubmitted?.();
    } catch (error) {
      setResult({ ok: false, value: error instanceof Error ? error.message : String(error) });
    } finally {
      setRunning(false);
    }
  };

  return (
    <Modal
      title={title}
      open={open}
      onCancel={close}
      width={width}
      destroyOnHidden
      mask={{ closable: false }}
      footer={[
        <Button key="close" onClick={close}>
          {result ? '关闭' : '取消'}
        </Button>,
        confirm ? (
          <ConfirmAction
            key="run"
            type="default"
            size="medium"
            title={confirm.title}
            description={confirm.description}
            onConfirm={run}
          >
            {okText}
          </ConfirmAction>
        ) : (
          <Button key="run" type="primary" loading={running} onClick={() => void run()}>
            {okText}
          </Button>
        ),
      ]}
    >
      {description ? (
        <div style={{ marginBottom: 12 }}>
          <Hint>{description}</Hint>
        </div>
      ) : null}
      <Form form={form} layout="vertical" initialValues={{ ...initialValuesOf(null, fields), ...(initialValues ?? {}) }}>
        <Row gutter={16}>
          {fields.map((field) => (
            <Col span={field.span ?? 12} key={field.name}>
              <Form.Item
                name={field.name}
                label={field.label}
                tooltip={field.tooltip}
                valuePropName={field.type === 'switch' ? 'checked' : 'value'}
                rules={rulesOf(field)}
              >
                {controlOf(field, false)}
              </Form.Item>
            </Col>
          ))}
        </Row>
      </Form>
      {result ? (
        <div style={{ marginTop: 16 }}>
          <div style={{ marginBottom: 8 }}>
            <StatusTag value={result.ok ? 'SUCCESS' : 'FAILED'} />
            <Hint style={{ marginLeft: 8 }}>{result.ok ? '接口已返回' : '请求失败'}</Hint>
          </div>
          {result.ok && renderResult ? renderResult(result.value) : <JsonBlock value={result.value} />}
        </div>
      ) : null}
    </Modal>
  );
}

/**
 * 后端 MailModels.SendOutcome 的完整展示。
 *
 * 通道测试失败时必须让运维看到服务商返回的 errorCode / errorMessage 原文，
 * 只弹一句"成功/失败"等于没测。邮件、短信与模板测试发送共用这一个渲染。
 */
export function renderSendOutcome(value: unknown): ReactNode {
  const outcome = value != null && typeof value === 'object' ? (value as Record<string, unknown>) : null;
  const known = outcome !== null && 'success' in outcome;
  const text = (key: string): string | null => {
    const raw = outcome?.[key];
    return raw == null || raw === '' ? null : String(raw);
  };
  return (
    <>
      {known ? (
        <KeyValue
          columns={2}
          items={[
            { label: '发送结果', value: <StatusTag value={outcome?.success === true ? 'SUCCESS' : 'FAILED'} /> },
            { label: '服务商', value: text('provider') },
            { label: '服务商消息 ID', value: text('providerMessageId') },
            { label: '错误码', value: text('errorCode') },
            { label: '错误信息', value: text('errorMessage') },
          ]}
        />
      ) : null}
      <div style={{ marginTop: known ? 12 : 0 }}>
        <Hint>接口原始返回</Hint>
        <div style={{ marginTop: 6 }}>
          <JsonBlock value={value} maxHeight={240} />
        </div>
      </div>
    </>
  );
}
