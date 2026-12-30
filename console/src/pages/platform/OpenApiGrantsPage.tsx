import { useEffect, useMemo, useRef, useState } from 'react';
import { Alert, Button, Checkbox, Drawer, Space, Spin, Tag, Tooltip } from 'antd';
import {
  loadAppGrants,
  loadOpenApiPermissions,
  saveAppGrants,
  type OpenApiAppGrant,
  type OpenApiPermissionView,
} from '@/api/openapi';
import { CrudPage, type CrudConfig } from '@/components/CrudPage';
import { Hint, KeyValue, StatusTag, TagList, ToneTag } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';

/** AppProtocol：只有签发客户端凭据的三类协议能拿 client_credentials 换令牌 */
const PROTOCOL_TEXT: Record<string, string> = {
  OIDC: 'OIDC',
  SAML2: 'SAML 2.0',
  CAS: 'CAS',
  JWT: 'JWT',
  PROXY: '反向代理',
  FORWARD_AUTH: 'Forward Auth',
  OAUTH2_PROXY: 'OAuth2 代理',
  API: 'API',
};

const PROTOCOL_OPTIONS = Object.entries(PROTOCOL_TEXT).map(([value, label]) => ({ label, value }));

const STATUS_OPTIONS = [
  { label: '活跃', value: 'ACTIVE' },
  { label: '已停用', value: 'DISABLED' },
  { label: '已归档', value: 'ARCHIVED' },
];

const WILDCARD = '*';

/**
 * 开放 API 授权：哪些应用可以调用哪些接口。
 *
 * <p>授权键是应用，不是用户：调用方拿的是 client_credentials 换来的令牌，服务端由
 * client_id 反查应用、再由应用反查租户。所以这一页列的是应用，而不是「主体」——
 * 把用户也列进来会让人以为授给某个人的权限能让他的应用调用接口。</p>
 */
export default function OpenApiGrantsPage() {
  const { hasPermission, isPlatformAdmin } = useSession();
  const [editing, setEditing] = useState<OpenApiAppGrant | null>(null);
  // CrudPage 自己持有分页状态，保存授权后只能借 toolbarExtra 拿到的 reload 刷新列表
  const reloadRef = useRef<() => void>(() => {});
  const canWrite = hasPermission('openapi:write');

  const config: CrudConfig<OpenApiAppGrant> = {
    title: '开放 API 授权',
    description: '为应用勾选可调用的开放接口权限码；未授权的接口一律返回 403，零授权即零调用',
    api: '/api/v1/open-apis/apps',
    rowKey: 'appId',
    // 应用本身在「应用管理」里维护，本页只配置授权：删除按钮必须收掉，
    // 否则它会去 DELETE 一个并不存在的端点
    rowDeletable: () => false,
    columns: [
      {
        title: '应用',
        dataIndex: 'name',
        width: 200,
        render: (value: unknown, record) =>
          value == null || value === '' ? (
            <span className="nx-faint">{record.code ?? `#${record.appId}`}</span>
          ) : (
            <span>
              {String(value)}
              {record.code ? <span className="nx-faint">（{record.code}）</span> : null}
            </span>
          ),
      },
      {
        title: '协议',
        dataIndex: 'protocol',
        width: 120,
        render: (value: unknown) => (
          <span className="nx-mono">{PROTOCOL_TEXT[String(value ?? '')] ?? String(value ?? '-')}</span>
        ),
      },
      { title: '应用状态', dataIndex: 'status', width: 100, status: true },
      {
        title: 'client_id',
        dataIndex: 'clientId',
        width: 220,
        render: (value: unknown) =>
          value == null || value === '' ? <span className="nx-faint">-</span> : <span className="nx-mono">{String(value)}</span>,
      },
      {
        title: '令牌调用',
        dataIndex: 'callable',
        width: 110,
        render: (value: unknown) =>
          value === true ? (
            <ToneTag tone="success">
              可调用
            </ToneTag>
          ) : (
            <Tooltip title="该协议不签发客户端凭据，无法用 client_credentials 换取访问令牌；请改用 API / OIDC / OAuth2 代理协议的应用">
              <Tag style={{ marginInlineEnd: 0 }}>不支持</Tag>
            </Tooltip>
          ),
      },
      {
        title: '已授权权限码',
        dataIndex: 'permissionCodes',
        render: (value: unknown) => {
          const codes = Array.isArray(value) ? value.map(String) : [];
          if (codes.includes(WILDCARD)) {
            // 通配之外还可能有跨租户那一项：它不随 * 生效，只显示 * 会让人以为它被覆盖掉了
            const extras = codes.filter((code) => code !== WILDCARD);
            return (
              <Space size={4} wrap>
                <ToneTag tone="green">
                  全部接口（*）
                </ToneTag>
                {extras.map((code) => (
                  <Tag key={code} style={{ marginInlineEnd: 0 }}>
                    {code}
                  </Tag>
                ))}
              </Space>
            );
          }
          return <TagList values={codes} max={3} />;
        },
      },
    ],
    filters: [
      { name: 'protocol', label: '协议', type: 'select', options: PROTOCOL_OPTIONS, width: 150 },
      { name: 'status', label: '应用状态', type: 'select', options: STATUS_OPTIONS, width: 130 },
    ],
    actions: canWrite
      ? [{ key: 'grants', label: '配置授权', run: (record) => setEditing(record) }]
      : [],
    toolbarExtra: (context) => {
      reloadRef.current = context.reload;
      return null;
    },
    detailExtra: (record) => [
      { label: '应用 ID', value: record.appId },
      { label: '应用编码', value: record.code },
      { label: 'client_id', value: record.clientId },
      { label: '授权条数', value: record.permissionCodes?.length ?? 0 },
    ],
  };

  return (
    <>
      <CrudPage<OpenApiAppGrant> {...config} />
      {editing ? (
        <GrantDrawer
          app={editing}
          canGrantCrossTenant={isPlatformAdmin}
          onClose={() => setEditing(null)}
          onSaved={() => reloadRef.current()}
        />
      ) : null}
    </>
  );
}

/**
 * 授权抽屉。
 *
 * <p>勾选清单取自后端 {@code FactoryApiCatalog.permissionViews()}，而不是权限点表：
 * 权限点表里还有 {@code audit:verify} 之类与开放接口毫无关系的码，摆进来只会让管理员
 * 选出一个永远用不上的授权。每组标题后的接口数量决定了这一勾的份量。</p>
 */
function GrantDrawer({
  app,
  canGrantCrossTenant,
  onClose,
  onSaved,
}: {
  app: OpenApiAppGrant;
  /** 当前登录人是否平台管理员：跨租户那一项只有他能授予（后端保存时还会再校一次） */
  canGrantCrossTenant: boolean;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [permissions, setPermissions] = useState<OpenApiPermissionView[]>([]);
  const [codes, setCodes] = useState<string[]>(app.permissionCodes ?? []);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    Promise.all([loadOpenApiPermissions(), loadAppGrants(app.appId)])
      .then(([views, granted]) => {
        if (!active) {
          return;
        }
        setPermissions(views ?? []);
        setCodes(granted ?? []);
      })
      .catch((caught) => {
        if (active) {
          // 读不到清单时不能退化成「空勾选」：那会让管理员以为应用没有任何授权，
          // 一保存就把原有授权全部清空
          setError(caught instanceof Error ? caught.message : '授权清单加载失败');
        }
      })
      .finally(() => {
        if (active) {
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, [app.appId]);

  const groups = useMemo(() => {
    const map = new Map<string, OpenApiPermissionView[]>();
    permissions.forEach((permission) => {
      // 跨租户那一项单独摆在通配旁边：它不随 * 生效，混在分组里会与通配的语义冲突
      if (permission.platformOnly) {
        return;
      }
      const key = permission.group ?? '其他';
      const list = map.get(key) ?? [];
      list.push(permission);
      map.set(key, list);
    });
    return Array.from(map.entries());
  }, [permissions]);

  const platformsOnly = useMemo(
    () => permissions.filter((permission) => permission.platformOnly),
    [permissions],
  );
  const platformOnlyCodes = useMemo(
    () => platformsOnly.map((permission) => permission.code),
    [platformsOnly],
  );
  // 只看服务端已有的授权，不看当前勾选状态：别人签发的那一项，本人只能取消、不能重新勾上
  const alreadyCrossTenant = new Set(
    (app.permissionCodes ?? []).filter((code) => platformOnlyCodes.includes(code)),
  );
  const crossTenantCodes = codes.filter((code) => platformOnlyCodes.includes(code));

  const wildcard = codes.includes(WILDCARD);

  const toggleWildcard = (checked: boolean) => {
    if (!checked) {
      setCodes(codes.filter((code) => code !== WILDCARD));
      return;
    }
    // 通配会覆盖普通权限码，但覆盖不了跨租户那一组：保留它们，
    // 否则一次「全部接口」的保存会把已签发的跨租户能力静默收走
    const keep = codes.filter((code) => platformOnlyCodes.includes(code));
    setCodes([WILDCARD, ...keep]);
  };

  /** 跨租户按数据集逐个勾：只同步用户就不必连带拿到权限树 */
  const setCrossTenantCodes = (checked: string[]) => {
    setCodes([...codes.filter((code) => !platformOnlyCodes.includes(code)), ...checked]);
  };

  const save = async () => {
    setSaving(true);
    try {
      await saveAppGrants(app.appId, codes);
      toastSuccess('授权已保存');
      onSaved();
      onClose();
    } catch {
      // 拦截器已弹出失败原因
    } finally {
      setSaving(false);
    }
  };

  return (
    <Drawer
      title={`配置授权 · ${app.name ?? app.code ?? app.appId}`}
      size={720}
      open
      onClose={onClose}
      destroyOnHidden
      footer={
        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
          <Button onClick={onClose}>取消</Button>
          <Button type="primary" loading={saving} disabled={loading || error !== null} onClick={() => void save()}>
            保存
          </Button>
        </div>
      }
    >
      <KeyValue
        columns={2}
        items={[
          { label: '应用编码', value: app.code },
          { label: '协议', value: PROTOCOL_TEXT[String(app.protocol ?? '')] ?? app.protocol },
          { label: 'client_id', value: <span className="nx-mono">{app.clientId ?? '-'}</span> },
          { label: '应用状态', value: <StatusTag value={app.status} /> },
        ]}
      />

      <div style={{ margin: '16px 0' }}>
        <Hint>
          授权按应用生效：该应用用 client_credentials 换取的令牌，只能调用这里勾选的接口，
          租户由应用反查得出，调用方无法切换。换令牌到调用的完整命令见「平台设置 → 开放 API 文档」。
        </Hint>
      </div>

      {error ? (
        <Alert
          type="error"
          showIcon
          style={{ marginBottom: 12 }}
          title="授权清单加载失败，为避免误清授权，保存已禁用"
          description={error}
        />
      ) : null}

      {app.callable === false ? (
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 12 }}
          title="该应用的协议不签发客户端凭据，保存授权也不会改变「无法换取令牌」这一事实。"
        />
      ) : null}

      {loading ? (
        <Spin />
      ) : (
        <>
          <div
            style={{
              padding: '10px 12px',
              border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
              background: 'var(--nx-fill)',
              marginBottom: 16,
            }}
          >
            <Checkbox checked={wildcard} onChange={(event) => toggleWildcard(event.target.checked)}>
              授予全部接口（*）
            </Checkbox>
            <div style={{ marginTop: 4 }}>
              <Hint>
                通配授权一旦勾选，下方逐项勾选不再生效；新增的出厂接口也会自动被这个应用调用到。
                唯一例外是下面那组跨租户目录导出 —— 它们不随 * 生效，要单独勾。
              </Hint>
            </div>
          </div>

          {platformsOnly.length > 0 ? (
            <div
              style={{
                padding: '10px 12px',
                border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
                background: 'var(--nx-fill)',
                marginBottom: 16,
              }}
            >
              <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 6 }}>
                跨租户目录导出（/open/v1/directory/**）
              </div>
              <Checkbox.Group
                value={crossTenantCodes}
                onChange={(checked) => setCrossTenantCodes(checked.map(String))}
              >
                <Space orientation="vertical" size={4}>
                  {platformsOnly.map((permission) => (
                    <Checkbox
                      key={permission.code}
                      value={permission.code}
                      disabled={!canGrantCrossTenant && !alreadyCrossTenant.has(permission.code)}
                    >
                      {permission.name ?? permission.code}
                      <span className="nx-mono" style={{ marginLeft: 6, opacity: 0.7 }}>
                        {permission.code}
                      </span>
                    </Checkbox>
                  ))}
                </Space>
              </Checkbox.Group>
              <div style={{ marginTop: 6 }}>
                <Hint>
                  按数据集逐项授权：只同步用户就只勾用户，不必连带拿到权限树。
                  这一组不随通配（*）生效，且只有平台管理员能授予。
                  {!canGrantCrossTenant && alreadyCrossTenant.size > 0
                    ? ' 已有项是此前由平台管理员授予的，你可以取消，但取消后不能重新勾上。'
                    : ''}
                </Hint>
              </div>
            </div>
          ) : null}

          {groups.length === 0 ? <Hint>没有可授权的权限码。</Hint> : null}

          {groups.map(([group, items]) => {
            const groupCodes = items.map((item) => item.code);
            const selected = wildcard ? [] : codes.filter((code) => groupCodes.includes(code));
            return (
              <div key={group} style={{ marginBottom: 18 }}>
                <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, marginBottom: 8 }}>
                  <span style={{ fontSize: 13, fontWeight: 600 }}>{group}</span>
                  <Hint>{items.reduce((sum, item) => sum + (item.operations ?? 0), 0)} 个接口</Hint>
                </div>
                <Checkbox.Group
                  value={selected}
                  disabled={wildcard}
                  onChange={(checked) => {
                    const rest = codes.filter((code) => !groupCodes.includes(code));
                    setCodes([...rest, ...checked.map(String)]);
                  }}
                >
                  <Space orientation="vertical" size={4}>
                    {items.map((item) => (
                      <Checkbox key={item.code} value={item.code}>
                        <span className="nx-mono">{item.code}</span>
                        {item.operations ? <Hint>（{item.operations} 个接口）</Hint> : null}
                      </Checkbox>
                    ))}
                  </Space>
                </Checkbox.Group>
              </div>
            );
          })}
        </>
      )}
    </Drawer>
  );
}
