import { useCallback, useEffect, useMemo, useState } from 'react';
import { Alert, Button, Tag } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { reasonOf } from '@/api/client';
import {
  loadOpenApiDoc,
  type OpenApiCustomDoc,
  type OpenApiDoc,
  type OpenApiOperationDoc,
  type OpenApiParam,
} from '@/api/openapi';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { Hint, JsonBlock, KeyValue, MethodTag, SectionPanel, StatusTag } from '@/components/ui';
import OpenApiGuidePanel from './OpenApiGuidePanel';

interface OperationEntry {
  group: string;
  operation: OpenApiOperationDoc;
}

/**
 * 生成一条可以直接粘到终端的调用样例。
 *
 * <p>路径用当前控制台的 origin 拼：调用方真正要打的是部署后的域名，
 * 样例里写死 localhost 会让调用方以为自己配错了。请求体直接用后端反射 DTO 得到的示例，
 * 两份示例分开维护会不一致。</p>
 */
function sampleCurl(operation: OpenApiOperationDoc, origin: string): string {
  const lines = [
    `curl -X ${operation.method} '${origin}${operation.path}'`,
    "  -H 'Authorization: Bearer $ACCESS_TOKEN'",
  ];
  const example = operation.bodyExample?.trim();
  if (operation.body.length > 0 && example && example !== 'null') {
    lines.push("  -H 'Content-Type: application/json'");
    lines.push(`  -d '${example.replace(/'/g, "'\\''")}'`);
  }
  return lines.join(' \\\n');
}

/** 参数表：路径变量、查询参数、请求体三者共用，空集合整块不渲染。 */
function ParamTable({ title, params }: { title: string; params?: OpenApiParam[] }) {
  if (!params || params.length === 0) {
    return null;
  }
  return (
    <div style={{ marginTop: 16 }}>
      <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 6 }}>{title}</div>
      <DataTable<OpenApiParam>
        rowKey="name"
        size="small"
        source={{ records: params, loading: false, pagination: false }}
        columns={[
          {
            title: '参数',
            dataIndex: 'name',
            width: 180,
            render: (value: unknown) => <span className="nx-mono">{String(value ?? '-')}</span>,
          },
          {
            title: '类型',
            dataIndex: 'type',
            width: 110,
            render: (value: unknown) => (value == null || value === '' ? '-' : String(value)),
          },
          {
            title: '必填',
            dataIndex: 'required',
            width: 80,
            render: (value: unknown) => (value === true ? '是' : <span className="nx-faint">否</span>),
          },
          {
            title: '说明',
            dataIndex: 'description',
            render: (value: unknown) =>
              value == null || value === '' ? <span className="nx-faint">-</span> : String(value),
          },
          {
            title: '示例',
            dataIndex: 'example',
            width: 160,
            render: (value: unknown) =>
              value == null || value === '' ? (
                <span className="nx-faint">-</span>
              ) : (
                <span className="nx-mono">{String(value)}</span>
              ),
          },
        ]}
      />
    </div>
  );
}

/**
 * 开放 API 文档。
 *
 * <p>内容全部来自后端 {@code OpenApiDocBuilder}：操作目录、参数说明、必填与示例都由出厂操作定义
 * 与入参 DTO 反射得出，页面只负责排版。文档若另有一份手写来源，改代码的人不会记得同步，
 * 调用方拿到的就是一份「写着支持、一调就 400」的说明书。</p>
 */
export default function OpenApiDocsPage() {
  const [doc, setDoc] = useState<OpenApiDoc | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeCode, setActiveCode] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setDoc(await loadOpenApiDoc());
      setError(null);
    } catch (caught) {
      // 空文档会被读成「平台没有开放接口」，必须在页面上显示失败原因
      setError(reasonOf(caught));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const entries = useMemo<OperationEntry[]>(() => {
    const list: OperationEntry[] = [];
    (doc?.groups ?? []).forEach((group) => {
      group.operations.forEach((operation) => list.push({ group: group.name, operation }));
    });
    return list;
  }, [doc]);

  // 未选中或选中的操作已下线（后端改了目录）时回落到第一条，避免右侧全空
  const current = entries.find((entry) => entry.operation.code === activeCode) ?? entries[0];
  const origin = typeof window === 'undefined' ? '' : window.location.origin;

  const refresh = (
    <Button icon={<ReloadOutlined />} loading={loading} onClick={() => void load()}>
      刷新
    </Button>
  );

  if (error) {
    return (
      <PageContainer title="开放 API 文档" description="出厂接口与自定义接口的调用说明" extra={refresh}>
        <Alert
          type="error"
          showIcon
          title="文档加载失败"
          description={error}
          action={
            <Button size="small" onClick={() => void load()}>
              重试
            </Button>
          }
        />
      </PageContainer>
    );
  }

  return (
    <PageContainer
      title={doc?.title ?? '开放 API 文档'}
      description="除「目录同步」分组外，所有接口以调用方应用所属租户为隔离边界；「目录同步」跨租户一次性返回全量，准入是「平台租户（tenant_id=0）的应用」或「平台管理员为该应用按数据集授予 directory:<数据集>:read」"
      extra={refresh}
    >
      {/* 调用方最先需要的不是接口列表，而是「我该怎么打通」；这一块把步骤、可执行片段与错误处置放在首屏 */}
      {doc ? (
        <OpenApiGuidePanel
          doc={doc}
          origin={origin}
          sample={entries[0]?.operation}
          operationCount={entries.length}
        />
      ) : null}

      <div style={{ display: 'flex', gap: 16, alignItems: 'flex-start', marginTop: 16 }}>
        <div style={{ width: 272, flexShrink: 0 }}>
          <SectionPanel title="接口目录" description={`共 ${entries.length} 个出厂接口`}>
            {(doc?.groups ?? []).map((group) => (
              <div key={group.name} style={{ marginBottom: 10 }}>
                <div style={{ padding: '4px 8px', fontSize: 12, color: 'var(--nx-muted)' }}>{group.name}</div>
                {group.operations.map((operation) => {
                  const selected = current?.operation.code === operation.code;
                  return (
                    <button
                      key={operation.code}
                      type="button"
                      onClick={() => setActiveCode(operation.code)}
                      title={operation.name}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 6,
                        width: '100%',
                        padding: '5px 8px',
                        border: 'none',
                        borderLeft: selected ? '3px solid var(--nx-black)' : '3px solid transparent',
                        background: selected ? 'var(--nx-fill)' : 'transparent',
                        cursor: 'pointer',
                        fontSize: 13,
                        textAlign: 'left',
                      }}
                    >
                      <MethodTag method={operation.method} />
                      <span
                        style={{
                          minWidth: 0,
                          overflow: 'hidden',
                          whiteSpace: 'nowrap',
                          textOverflow: 'ellipsis',
                        }}
                      >
                        {operation.name}
                      </span>
                    </button>
                  );
                })}
              </div>
            ))}
            {entries.length === 0 ? <Hint>没有可展示的出厂接口。</Hint> : null}
          </SectionPanel>
        </div>

        <div style={{ flex: 1, minWidth: 0 }}>
          {current ? (
            <SectionPanel
              title={
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                  <MethodTag method={current.operation.method} />
                  {current.operation.name}
                </span>
              }
              description={current.operation.description ?? undefined}
              extra={<Tag style={{ marginInlineEnd: 0 }}>{current.group}</Tag>}
            >
              <div
                className="nx-mono"
                style={{
                  padding: '8px 10px',
                  background: 'var(--nx-fill)',
                  border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
                  fontSize: 13,
                  wordBreak: 'break-all',
                }}
              >
                {current.operation.method} {current.operation.path}
              </div>

              <div style={{ marginTop: 14 }}>
                <KeyValue
                  columns={2}
                  items={[
                    { label: '操作编码', value: <span className="nx-mono">{current.operation.code}</span> },
                    {
                      label: '所需权限码',
                      value: current.operation.permission ? (
                        <span className="nx-mono">{current.operation.permission}</span>
                      ) : (
                        <Hint>仅需认证，无需额外授权</Hint>
                      ),
                    },
                  ]}
                />
              </div>

              <ParamTable title="路径参数" params={current.operation.pathVariables} />
              <ParamTable title="查询参数" params={current.operation.parameters} />
              <ParamTable title="请求体" params={current.operation.body} />

              {current.operation.bodyExample && current.operation.bodyExample !== 'null' ? (
                <div style={{ marginTop: 16 }}>
                  <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 6 }}>请求体示例</div>
                  <JsonBlock value={current.operation.bodyExample} maxHeight={260} />
                </div>
              ) : null}

              <div style={{ marginTop: 16 }}>
                <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 6 }}>调用示例</div>
                <JsonBlock value={sampleCurl(current.operation, origin)} maxHeight={220} />
                <div style={{ marginTop: 6 }}>
                  <Hint>
                    业务错误同样返回 HTTP 200，错误码在响应体的 code 字段；认证与授权失败由安全链返回 401/403。
                  </Hint>
                </div>
              </div>
            </SectionPanel>
          ) : (
            <SectionPanel title="接口详情">
              <Hint>左侧目录为空，暂无接口可展示。</Hint>
            </SectionPanel>
          )}
        </div>
      </div>

      <div style={{ marginTop: 16 }}>
        <SectionPanel
          title="本租户的自定义接口"
          description="把出厂接口包装成面向调用方的专属路径；在「自定义接口」页面维护"
          extra={<Tag style={{ marginInlineEnd: 0 }}>{doc?.customs?.length ?? 0} 个</Tag>}
        >
          <DataTable<OpenApiCustomDoc>
            rowKey="id"
            size="small"
            source={{ records: doc?.customs ?? [], loading, pagination: false }}
            columns={[
              { title: '名称', dataIndex: 'name', width: 180 },
              {
                title: '对外路径',
                dataIndex: 'path',
                width: 300,
                render: (value: unknown, record) => (
                  <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <MethodTag method={record.method} />
                    <span className="nx-mono">{String(value ?? '-')}</span>
                  </span>
                ),
              },
              {
                title: '绑定出厂操作',
                dataIndex: 'operationName',
                width: 180,
                render: (value: unknown, record) => String(value ?? record.operationCode ?? '-'),
              },
              {
                title: '附加权限码',
                dataIndex: 'permissionCode',
                width: 160,
                render: (value: unknown) =>
                  value == null || value === '' ? (
                    <span className="nx-faint">-</span>
                  ) : (
                    <span className="nx-mono">{String(value)}</span>
                  ),
              },
              {
                title: '预置参数',
                dataIndex: 'presetParams',
                render: (value: unknown) => {
                  const params = Array.isArray(value) ? (value as OpenApiParam[]) : [];
                  if (params.length === 0) {
                    return <span className="nx-faint">-</span>;
                  }
                  return (
                    <span className="nx-mono" style={{ fontSize: 12 }}>
                      {params.map((param) => param.name).join(', ')}
                    </span>
                  );
                },
              },
              {
                title: '状态',
                dataIndex: 'status',
                width: 90,
                render: (value: unknown) => <StatusTag value={value == null ? null : String(value)} />,
              },
            ]}
            locale={{ emptyText: <div className="nx-empty">本租户尚未配置自定义接口</div> }}
          />
        </SectionPanel>
      </div>
    </PageContainer>
  );
}
