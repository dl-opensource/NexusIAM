import { useCallback, useEffect, useLayoutEffect, useState } from 'react';
import { Button, Form, Input, Modal, Select, Switch } from 'antd';
import { get, post, put } from '@/api/client';
import { PageContainer } from '@/components/PageContainer';
import { ConfirmAction, Hint, KeyValue, SectionPanel, StatusTag } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';

interface StorageConfig {
  type?: string;
  source?: string;
  endpoint?: string | null;
  region?: string | null;
  bucket?: string | null;
  accessKey?: string | null;
  secretKeyConfigured?: boolean;
  pathStyleAccess?: boolean;
  s3ClientReady?: boolean;
  localAvailable?: boolean;
  localDir?: string | null;
}

interface StorageForm {
  type: 'local' | 's3';
  endpoint?: string;
  region?: string;
  bucket?: string;
  accessKey?: string;
  secretKey?: string;
  pathStyleAccess?: boolean;
}

interface ProbeStep {
  name?: string;
  success?: boolean;
  message?: string | null;
  latencyMs?: number | null;
}

interface ProbeResult {
  success?: boolean;
  latencyMs?: number | null;
  type?: string;
  bucket?: string | null;
  region?: string | null;
  endpoint?: string | null;
  message?: string | null;
  steps?: ProbeStep[];
}

/**
 * 服务商预设只是把常见的 endpoint / region / 路径风格填进表单，填完仍可手改，
 * 正确性由「测试连接」在保存前把关 —— 各家地域字符串会变，不能当成硬编码真理。
 */
const PRESETS: {
  value: string;
  label: string;
  endpoint: string;
  region: string;
  pathStyleAccess: boolean;
  hint: string;
}[] = [
  {
    value: 'oss',
    label: '阿里云 OSS',
    endpoint: 'https://oss-cn-hangzhou.aliyuncs.com',
    region: 'oss-cn-hangzhou',
    pathStyleAccess: false,
    hint: '把 cn-hangzhou 换成 Bucket 实际所在地域',
  },
  {
    value: 'cos',
    label: '腾讯云 COS',
    endpoint: 'https://cos.ap-guangzhou.myqcloud.com',
    region: 'ap-guangzhou',
    pathStyleAccess: false,
    hint: '把 ap-guangzhou 换成 Bucket 实际所在地域',
  },
  {
    value: 'minio',
    label: 'MinIO',
    endpoint: 'http://127.0.0.1:9000',
    region: 'us-east-1',
    pathStyleAccess: true,
    hint: '自建 MinIO 必须开启路径风格访问',
  },
  {
    value: 'aws',
    label: 'AWS S3',
    endpoint: 'https://s3.us-east-1.amazonaws.com',
    region: 'us-east-1',
    pathStyleAccess: false,
    hint: 'Endpoint 也可留空，由 SDK 按 Region 推导',
  },
  {
    value: 'custom',
    label: '自定义 S3 兼容',
    endpoint: '',
    region: '',
    pathStyleAccess: true,
    hint: '手动填写全部参数',
  },
];

const EMPTY_FORM: StorageForm = {
  type: 'local',
  endpoint: '',
  region: '',
  bucket: '',
  accessKey: '',
  secretKey: '',
  pathStyleAccess: true,
};

function formValuesOf(config: StorageConfig): StorageForm {
  return {
    type: config.type === 's3' ? 's3' : 'local',
    endpoint: config.endpoint ?? '',
    region: config.region ?? '',
    bucket: config.bucket ?? '',
    accessKey: config.accessKey ?? '',
    // SecretKey 永不回填：留空即「不修改」，也避免明文长期驻留在浏览器表单里
    secretKey: '',
    pathStyleAccess: config.pathStyleAccess ?? false,
  };
}

/**
 * 请求体三种语义，必须严格区分：
 * - 普通字段发**空串**表示显式清空（比如从 MinIO 迁到 AWS S3 要清掉 Endpoint）；
 *   不能发 undefined，后端把「字段缺省」当成保持现值，清空意图会丢失。
 * - SecretKey 留空表示**不修改**，整个键从请求体里去掉，发空串会被当成清空凭据。
 * - 填了值的字段原样发送，保存后以页面所见为准（优先于环境变量）。
 */
function payloadOf(values: StorageForm): StorageForm {
  const body: StorageForm = {
    type: values.type,
    endpoint: values.endpoint?.trim() ?? '',
    region: values.region?.trim() ?? '',
    bucket: values.bucket?.trim() ?? '',
    accessKey: values.accessKey?.trim() ?? '',
    pathStyleAccess: values.pathStyleAccess ?? false,
  };
  const secret = values.secretKey?.trim();
  if (secret) {
    body.secretKey = secret;
  }
  return body;
}

/**
 * 对象存储：配置文件上传落到哪里。
 *
 * 后端把这几项存进 nxi_system_config（tenant 0，平台级），S3 客户端按配置变化热重建，
 * 所以保存即生效、不用重启。切换存储类型不会迁移历史文件：每条资产都记着自己上传时的
 * storageType，读取时按它路由，旧文件继续从原来的后端读。
 */
export default function StoragePage() {
  const { hasPermission } = useSession();
  const [form] = Form.useForm<StorageForm>();
  const [config, setConfig] = useState<StorageConfig | null>(null);
  const [loading, setLoading] = useState(false);
  const [testing, setTesting] = useState(false);
  const [probe, setProbe] = useState<ProbeResult | null>(null);
  const [preset, setPreset] = useState<string>('custom');

  const canWrite = hasPermission('storage:write');
  const canTest = hasPermission('storage:test');
  const type = Form.useWatch('type', form) ?? 'local';
  const isS3 = type === 's3';

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setConfig(await get<StorageConfig>('/api/v1/storage/config'));
    } catch {
      // 拦截器已弹出错误提示
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  /**
   * 配置到达后把表单拉齐到服务端真值。
   *
   * <p>先 resetFields() 再 setFieldsValue()：FormStore 由 Form.useForm() 持有、活在本组件里，
   * 只 setFieldsValue 是合并语义，上一次留下的字段（尤其是切过存储类型后被隐藏的 S3 字段）
   * 会残留下来并被一起提交。</p>
   */
  useLayoutEffect(() => {
    if (config) {
      form.resetFields();
      form.setFieldsValue(formValuesOf(config));
    }
  }, [config, form]);

  const applyPreset = (value: string) => {
    setPreset(value);
    const hit = PRESETS.find((item) => item.value === value);
    if (!hit) {
      return;
    }
    form.setFieldsValue({
      endpoint: hit.endpoint,
      region: hit.region,
      pathStyleAccess: hit.pathStyleAccess,
    });
  };

  const runTest = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    setTesting(true);
    try {
      // 后端会真去写一个探针对象再读回删除，跨公网可能很慢，超时放宽到 120 秒
      setProbe(await post<ProbeResult>('/api/v1/storage/test', payloadOf(values), { timeout: 120_000 }));
    } catch {
      // 拦截器已提示；试连本身的失败走 success=false，不会进到这里
    } finally {
      setTesting(false);
    }
  };

  const submit = async () => {
    const values = await form.validateFields().catch(() => null);
    if (!values) {
      return;
    }
    const saved = await put<StorageConfig>('/api/v1/storage/config', payloadOf(values));
    setConfig(saved);
    setPreset('custom');
    toastSuccess('存储配置已保存并生效，无需重启');
  };

  const presetHint = PRESETS.find((item) => item.value === preset)?.hint;

  return (
    <PageContainer
      title="对象存储"
      description="配置文件上传的后端存储位置。默认为本地磁盘，多副本部署或需要持久化时改为 S3 兼容对象存储（阿里云 OSS、腾讯云 COS、MinIO、AWS S3）。保存后立即生效，无需重启。"
      extra={
        <Button size="small" loading={loading} onClick={() => void load()}>
          刷新
        </Button>
      }
    >
      <SectionPanel title="当前状态" description="实际生效的配置：数据库配置优先，未配置的项回退 application.yml 与环境变量">
        <KeyValue
          columns={3}
          items={[
            {
              label: '生效类型',
              value: (
                <StatusTag
                  value={config?.type === 's3' ? 'S3' : 'LOCAL'}
                  map={{ LOCAL: { text: '本地磁盘' }, S3: { text: 'S3 兼容对象存储' } }}
                />
              ),
            },
            {
              label: '配置来源',
              value: config?.source === 'database' ? '数据库（已在页面保存）' : 'application.yml / 环境变量',
            },
            {
              label: 'S3 凭证',
              value: (
                <StatusTag
                  value={config?.s3ClientReady ? 'READY' : 'INCOMPLETE'}
                  map={{
                    READY: { text: '已配置齐全', color: 'success' },
                    INCOMPLETE: { text: '不完整', color: 'warning' },
                  }}
                />
              ),
            },
            { label: 'Bucket', value: config?.bucket },
            { label: 'Endpoint', value: config?.endpoint },
            { label: 'Region', value: config?.region },
            {
              label: '路径风格访问',
              value: config?.pathStyleAccess ? '开启（MinIO）' : '关闭（虚拟主机风格）',
            },
            { label: 'AccessKey ID', value: config?.accessKey },
            {
              label: 'Secret Access Key',
              value: (
                <StatusTag
                  value={config?.secretKeyConfigured ? 'CONFIGURED' : 'MISSING'}
                  map={{
                    CONFIGURED: { text: '已配置', color: 'success' },
                    MISSING: { text: '未配置', color: 'warning' },
                  }}
                />
              ),
            },
            {
              label: '本地目录',
              value: config?.localDir ? (
                <span className="nx-mono">{config.localDir}</span>
              ) : null,
            },
            {
              label: '本地目录可写',
              value: (
                <StatusTag
                  value={config?.localAvailable ? 'SUCCESS' : 'FAILED'}
                  map={{ SUCCESS: { text: '可写' }, FAILED: { text: '不可写' } }}
                />
              ),
            },
          ]}
        />
      </SectionPanel>

      <SectionPanel
        title="存储配置"
        description="仅平台管理员可修改，配置为平台级全局（所有租户共用同一套对象存储）"
      >
        <Form form={form} layout="vertical" initialValues={EMPTY_FORM} disabled={!canWrite}>
          <Form.Item name="type" label="存储类型" tooltip="切换后新上传的文件写入新位置，不会自动迁移历史文件">
            <Select
              options={[
                { label: '本地磁盘（默认，单机部署）', value: 'local' },
                { label: 'S3 兼容对象存储（阿里云 OSS / 腾讯云 COS / MinIO / AWS S3）', value: 's3' },
              ]}
            />
          </Form.Item>
          <Hint>切换存储类型后，已上传的文件仍按其记录的原位置读取，不会被迁移，也不会失效。</Hint>

          {isS3 ? (
            <>
              <Form.Item label="服务商预设" tooltip="只是把常见参数填进下面的表单，填完仍可手改" style={{ marginTop: 16 }}>
                <Select value={preset} options={PRESETS.map((item) => ({ label: item.label, value: item.value }))} onChange={applyPreset} />
              </Form.Item>
              {presetHint ? <Hint>{presetHint}</Hint> : null}

              <Form.Item
                name="endpoint"
                label="Endpoint"
                style={{ marginTop: 16 }}
                tooltip="S3 兼容服务地址，必须带 http:// 或 https://。AWS S3 可留空由 SDK 按 Region 推导"
                rules={[
                  {
                    validator: (_rule, value: string | undefined) => {
                      const text = (value ?? '').trim();
                      if (text === '' || text.startsWith('http://') || text.startsWith('https://')) {
                        return Promise.resolve();
                      }
                      return Promise.reject(new Error('必须以 http:// 或 https:// 开头'));
                    },
                  },
                ]}
              >
                <Input className="nx-mono" placeholder="https://oss-cn-hangzhou.aliyuncs.com" autoComplete="off" />
              </Form.Item>

              <Form.Item name="region" label="Region" tooltip="阿里云 OSS 形如 oss-cn-hangzhou，腾讯云 COS 形如 ap-guangzhou">
                <Input className="nx-mono" placeholder="oss-cn-hangzhou" autoComplete="off" />
              </Form.Item>

              <Form.Item name="bucket" label="Bucket" rules={[{ required: true, message: '请填写 Bucket' }]}>
                <Input className="nx-mono" placeholder="nexusiam" autoComplete="off" />
              </Form.Item>

              <Form.Item name="accessKey" label="AccessKey ID" rules={[{ required: true, message: '请填写 AccessKey ID' }]}>
                <Input className="nx-mono" autoComplete="off" />
              </Form.Item>

              <Form.Item
                name="secretKey"
                label="Secret Access Key"
                tooltip="落库前加密存储，之后不再回显"
                extra={
                  config?.secretKeyConfigured ? (
                    <StatusTag
                      value="CONFIGURED"
                      map={{ CONFIGURED: { text: '已配置，留空表示不修改', color: 'success' } }}
                    />
                  ) : (
                    <StatusTag value="MISSING" map={{ MISSING: { text: '尚未配置', color: 'warning' } }} />
                  )
                }
              >
                <Input.Password autoComplete="new-password" placeholder="留空表示不修改" />
              </Form.Item>

              <Form.Item
                name="pathStyleAccess"
                label="路径风格访问"
                valuePropName="checked"
                tooltip="MinIO 需要开启；阿里云 OSS、腾讯云 COS、AWS S3 需要关闭（虚拟主机风格）"
              >
                <Switch checkedChildren="开" unCheckedChildren="关" />
              </Form.Item>
              <Hint>路径风格：bucket 作为 URL 路径的一段（MinIO）。关闭后 bucket 作为域名前缀（公有云对象存储）。</Hint>
            </>
          ) : null}

          <div style={{ display: 'flex', gap: 8, marginTop: 20 }}>
            {canTest ? (
              <Button size="medium" loading={testing} disabled={!canWrite} onClick={() => void runTest()}>
                测试连接
              </Button>
            ) : null}
            {canWrite ? (
              <ConfirmAction
                title="保存存储配置？"
                description="保存后立即生效，之后的文件上传都会写入此处配置的位置。建议先点击「测试连接」确认可用。"
                okText="确认保存"
                danger={false}
                size="medium"
                type="default"
                onConfirm={submit}
              >
                保存
              </ConfirmAction>
            ) : null}
          </div>
        </Form>
      </SectionPanel>

      <Modal
        title="连接测试结果"
        open={probe !== null}
        onCancel={() => setProbe(null)}
        footer={<Button onClick={() => setProbe(null)}>关闭</Button>}
        width={720}
        destroyOnHidden
      >
        {probe ? (
          <>
            <KeyValue
              columns={2}
              items={[
                {
                  label: '结果',
                  value: <StatusTag value={probe.success ? 'SUCCESS' : 'FAILED'} />,
                },
                { label: '总耗时', value: `${probe.latencyMs ?? 0} ms` },
                { label: '存储类型', value: probe.type },
                { label: 'Bucket / 目录', value: probe.bucket },
                { label: 'Region', value: probe.region },
                { label: 'Endpoint', value: probe.endpoint },
                { label: '结论', value: probe.message },
              ]}
            />
            <div style={{ marginTop: 16, borderTop: 'var(--nx-line-width, 1px) solid var(--nx-line)' }}>
              {(probe.steps ?? []).map((step, index) => (
                <div
                  key={step.name ?? index}
                  style={{
                    display: 'flex',
                    gap: 10,
                    alignItems: 'baseline',
                    padding: '8px 0',
                    borderBottom: 'var(--nx-line-width, 1px) solid var(--nx-line)',
                  }}
                >
                  <StatusTag value={step.success ? 'SUCCESS' : 'FAILED'} />
                  <span style={{ minWidth: 110, flexShrink: 0 }}>{step.name}</span>
                  <span className="nx-faint" style={{ flexShrink: 0 }}>
                    {step.latencyMs ?? 0} ms
                  </span>
                  {step.message ? (
                    <span
                      className="nx-mono"
                      style={{
                        color: step.success ? 'var(--nx-muted)' : 'var(--nx-danger)',
                        wordBreak: 'break-all',
                        minWidth: 0,
                      }}
                    >
                      {step.message}
                    </span>
                  ) : null}
                </div>
              ))}
            </div>
          </>
        ) : null}
      </Modal>
    </PageContainer>
  );
}
