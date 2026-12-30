import { useEffect, useMemo, useState } from 'react';
import { loadOpenApiOperations, type OpenApiCustomRow, type OpenApiOperationOption } from '@/api/openapi';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { Hint, MethodTag } from '@/components/ui';

const METHOD_OPTIONS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].map((value) => ({ label: value, value }));

const STATUS_OPTIONS = [
  { label: '启用', value: 'ENABLED' },
  { label: '停用', value: 'DISABLED' },
];

const OPERATION_TOOLTIP =
  '自定义接口不能填任意地址：它只把一条出厂操作包装成专属路径，'
  + '参数通过「预置参数」收窄。放开自由 URL 等于给持有令牌的调用方开一个租户内的任意调用入口。';

const PRESET_TOOLTIP =
  '预置参数名必须是绑定操作的入参（查询参数、路径变量或请求体字段）。'
  + '实际调用时同名的请求参数优先，其余以此处为准；保存时后端会拒绝不属于该操作的键名。';

/**
 * 自定义接口：把出厂接口包装成面向调用方的专属路径。
 *
 * <p>「自定义」只体现在路径与方法上，执行体恒为出厂目录里的一条操作。这样既满足了
 * 「对外只暴露我需要的那几个接口」，又没有把能力边界交给配置者自行定义。</p>
 */
export default function OpenApiCustomPage() {
  const [operations, setOperations] = useState<OpenApiOperationOption[]>([]);
  const [loaded, setLoaded] = useState(false);

  useEffect(() => {
    let active = true;
    loadOpenApiOperations()
      .then((list) => {
        if (active) {
          setOperations(list ?? []);
        }
      })
      .catch(() => {
        // 清单读不到时退化为手填操作编码（见 buildFields），不阻断页面
        if (active) {
          setOperations([]);
        }
      })
      .finally(() => {
        if (active) {
          setLoaded(true);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const operationOptions = useMemo(
    () =>
      operations.map((operation) => ({
        label: `${operation.name}（${operation.code}）· ${operation.method} ${operation.path}`,
        value: operation.code,
      })),
    [operations],
  );

  const fields = useMemo<CrudField[]>(() => buildFields(operationOptions), [operationOptions]);
  const unavailable = loaded && operations.length === 0;

  const config: CrudConfig<OpenApiCustomRow> = {
    title: '自定义接口',
    description: '将出厂接口包装成面向调用方的专属路径与 HTTP 方法，可追加一道独立的权限码',
    api: '/api/v1/open-apis/custom',
    permission: { write: 'openapi:write', delete: 'openapi:delete' },
    createText: '新增自定义接口',
    notice: unavailable ? (
      <Hint>
        读不到出厂操作清单（可能缺少 openapi:read，或请求失败），本次只能手填操作编码。
        填错会在保存时被后端拒绝，并给出该操作的真实入参清单。
      </Hint>
    ) : undefined,
    columns: [
      {
        title: '接口编码',
        dataIndex: 'code',
        width: 180,
        render: (value, record) => (
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
            <MethodTag method={record.method} />
            <span className="nx-mono">{String(value ?? '-')}</span>
          </span>
        ),
      },
      { title: '名称', dataIndex: 'name', width: 180 },
      {
        title: '对外路径',
        dataIndex: 'path',
        width: 280,
        render: (value) => <span className="nx-mono">{String(value ?? '-')}</span>,
      },
      {
        title: '绑定出厂操作',
        dataIndex: 'operationName',
        width: 200,
        render: (value, record) => String(value ?? record.operationCode ?? '-'),
      },
      {
        title: '附加权限码',
        dataIndex: 'permissionCode',
        width: 150,
        render: (value) =>
          value == null || value === '' ? (
            <span className="nx-faint">-</span>
          ) : (
            <span className="nx-mono">{String(value)}</span>
          ),
      },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      { title: '更新人', dataIndex: 'createdBy', width: 130 },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    fields,
    detailExtra: (record) => [
      { label: '接口 ID', value: record.id },
      { label: '绑定操作编码', value: record.operationCode },
      { label: '排序值', value: record.sortNo },
      { label: '创建时间', value: record.createdAt },
    ],
  };

  return <CrudPage<OpenApiCustomRow> {...config} />;
}

/**
 * 表单字段。
 *
 * <p>「绑定出厂操作」在清单可用时是下拉，读不到清单时退回文本框：留一个空下拉会让新增
 * 根本提交不了，且管理员无法获知不可选的原因。</p>
 */
function buildFields(operationOptions: { label: string; value: string }[]): CrudField[] {
  const operationField: CrudField = operationOptions.length > 0
    ? {
        name: 'operationCode',
        label: '绑定出厂操作',
        type: 'select',
        options: operationOptions,
        required: true,
        span: 24,
        tooltip: OPERATION_TOOLTIP,
      }
    : {
        name: 'operationCode',
        label: '绑定出厂操作',
        required: true,
        span: 24,
        placeholder: '如 user.list',
        tooltip: OPERATION_TOOLTIP,
      };
  return [
    {
      name: 'code',
      label: '接口编码',
      required: true,
      readonlyOnEdit: true,
      placeholder: '如 user-summary',
      tooltip: '对外路径的一段：{方法} /open/v1/custom/{编码}；建好后再改会打断已对接的调用方，因此不可编辑',
    },
    { name: 'name', label: '名称', required: true, placeholder: '如 用户概要' },
    {
      name: 'method',
      label: 'HTTP 方法',
      type: 'select',
      options: METHOD_OPTIONS,
      required: true,
      initialValue: 'POST',
      tooltip: '对外开放的方法，可以与绑定的出厂操作不同（例如用 POST 暴露一次查询）',
    },
    operationField,
    {
      name: 'presetParams',
      label: '预置参数',
      type: 'json',
      jsonShape: 'object',
      span: 24,
      placeholder: '{"status":"ACTIVE"}',
      tooltip: PRESET_TOOLTIP,
    },
    {
      name: 'permissionCode',
      label: '附加权限码',
      placeholder: '如 report:read',
      tooltip: '填写后，调用方除出厂操作自身的权限码外还需持有该权限码，用于给自定义接口单独授权',
    },
    { name: 'sortNo', label: '排序值', type: 'number', placeholder: '数字越小越靠前' },
    { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, initialValue: 'ENABLED' },
    { name: 'description', label: '描述', type: 'textarea', span: 24 },
  ];
}
