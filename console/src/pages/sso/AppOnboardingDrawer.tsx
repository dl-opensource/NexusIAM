import { useCallback, useEffect, useRef, useState } from 'react';
import { Alert, Button, Drawer, Space, Spin, Tabs, Tag, Typography } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import { loadAppOnboarding, type AppOnboarding } from '@/api/app';
import { reasonOf } from '@/api/client';
import { Hint, JsonBlock, KeyValue, SectionPanel, TagList } from '@/components/ui';

/** 只需要这三样就能拉指引，不必等详情接口回来。与 AppUsageTarget 同形。 */
export interface AppOnboardingTarget {
  id: number;
  code?: string;
  name?: string;
}

const PROTOCOL_LABELS: Record<string, string> = {
  OIDC: 'OIDC',
  SAML2: 'SAML 2.0',
  CAS: 'CAS',
  JWT: 'JWT 直发',
  PROXY: '反向代理',
  FORWARD_AUTH: 'Forward Auth',
  OAUTH2_PROXY: 'oauth2-proxy',
  API: '开放 API',
};

function copyable(value?: string | null) {
  if (!value) {
    return <span className="nx-faint">-</span>;
  }
  return (
    <Typography.Text className="nx-mono" copyable={{ text: value }} style={{ fontSize: 12 }}>
      {value}
    </Typography.Text>
  );
}

/**
 * 应用侧接入指引抽屉：建完应用之后「对面那个系统该怎么配」的那一半。
 *
 * <p>存在的理由很具体：模板目录把本平台这一侧的协议参数预填对了，但管理员还要对着自家应用的
 * OIDC 库 / SAML SP 设置页逐项填一遍，而填错的典型形态（回调地址差一个尾斜杠、entityID 差一个字符、
 * scope 多传一个）<b>保存期都不报错</b>，只在用户点登录那一刻失败，现场看到的是「对面说登不进来」。
 * 所以这里把权威地址、已登记参数、按协议的步骤与排查顺序摆在一起。</p>
 *
 * <p><b>地址与步骤全部来自后端。</b>前端不拼 URL、不自己编步骤：issuer 变更后前端拼接的值
 * 不会跟着变，过期地址比缺失地址更易导致误配置。前端只负责排版与复制。</p>
 *
 * <p>「接入前还缺什么」放在最上面而不是最下面：它列的是保存期不报错、但登录一定失败的缺口
 * （没绑 SP、回调白名单空、机密客户端还没签发密钥）。放在末尾等于让人照着配完一遍才发现缺一步。</p>
 */
export function AppOnboardingDrawer({
  target,
  onClose,
}: {
  target: AppOnboardingTarget | null;
  onClose: () => void;
}) {
  const [guide, setGuide] = useState<AppOnboarding | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);
  // 切换应用或重试会让两个请求同时进行，较晚返回的旧响应不能覆盖新应用的结果
  const latest = useRef(0);
  const appId = target?.id ?? null;

  const reload = useCallback(() => setNonce((value) => value + 1), []);

  useEffect(() => {
    if (appId === null) {
      return;
    }
    const seq = ++latest.current;
    setLoading(true);
    setError(null);
    loadAppOnboarding(appId).then(
      (data) => {
        if (seq !== latest.current) {
          return;
        }
        setGuide(data);
        setLoading(false);
      },
      (cause: unknown) => {
        if (seq !== latest.current) {
          return;
        }
        // 失败态必须与「这个协议没有端点」分得开：前者摊出原因加重试，后者才是空表
        setGuide(null);
        setError(reasonOf(cause));
        setLoading(false);
      },
    );
  }, [appId, nonce]);

  const protocol = guide?.protocol ?? '';
  const endpoints = guide?.endpoints ?? [];
  const steps = guide?.steps ?? [];
  const snippets = guide?.snippets ?? [];
  const blockers = guide?.blockers ?? [];
  const troubleshooting = guide?.troubleshooting ?? [];
  const oidcFamily = protocol === 'OIDC' || protocol === 'OAUTH2_PROXY' || protocol === 'API';

  return (
    <Drawer
      title={target?.name ? `接入指引 · ${target.name}` : '应用接入指引'}
      size={760}
      open={target !== null}
      onClose={onClose}
      destroyOnHidden
      extra={
        <Space size={8}>
          {protocol ? <Tag style={{ marginInlineEnd: 0 }}>{PROTOCOL_LABELS[protocol] ?? protocol}</Tag> : null}
          <Button icon={<ReloadOutlined />} loading={loading} onClick={reload}>
            重新读取
          </Button>
        </Space>
      }
    >
      {error ? (
        <div className="nx-empty">
          <div>接入指引读取失败：{error}</div>
          <Button size="small" style={{ marginTop: 12 }} onClick={reload}>
            重试
          </Button>
        </div>
      ) : loading && !guide ? (
        <div className="nx-empty">
          <Spin />
        </div>
      ) : guide ? (
        <Space orientation="vertical" size={16} style={{ width: '100%' }}>
          {blockers.length > 0 ? (
            <Alert
              type="warning"
              showIcon
              title="接入前还缺这些，配完也会登录失败"
              description={
                <ul style={{ margin: 0, paddingLeft: 18 }}>
                  {blockers.map((text, index) => (
                    <li key={index}>{text}</li>
                  ))}
                </ul>
              }
            />
          ) : null}

          <SectionPanel
            title="凭据"
            description={
              guide.publicClient
                ? '公共客户端：没有 client_secret，安全性全靠 PKCE'
                : 'client_secret 只在创建与轮换的那一次响应里出现，服务端存的是哈希，之后取不回明文'
            }
          >
            <KeyValue
              columns={2}
              items={[
                { label: '应用编码', value: copyable(guide.code) },
                { label: 'client_id', value: copyable(guide.clientId) },
                {
                  label: '客户端密钥',
                  value: guide.publicClient
                    ? '不适用（公共客户端）'
                    : guide.secretIssued
                      ? '已签发；明文丢了只能轮换'
                      : '尚未签发',
                },
                { label: 'issuer', value: copyable(guide.issuer) },
              ]}
            />
          </SectionPanel>

          <SectionPanel
            title="端点地址"
            description="填进应用侧配置的就是这些值；地址由后端按平台对外地址推导，改过 issuer 之后这里会跟着变"
          >
            {endpoints.length === 0 ? (
              <div className="nx-empty">这个协议没有可填的端点地址</div>
            ) : (
              <Space orientation="vertical" size={10} style={{ width: '100%' }}>
                {endpoints.map((endpoint, index) => (
                  <div key={index}>
                    <div style={{ fontSize: 13, fontWeight: 600 }}>{endpoint.label}</div>
                    <div style={{ marginTop: 2 }}>{copyable(endpoint.url)}</div>
                    {endpoint.note ? <Hint style={{ display: 'block', marginTop: 2 }}>{endpoint.note}</Hint> : null}
                  </div>
                ))}
              </Space>
            )}
          </SectionPanel>

          <SectionPanel
            title="已登记的协议参数"
            description="应用侧必须与这些值对齐；不一致的地方保存期不报错，只在登录那一刻失败"
          >
            <KeyValue
              columns={1}
              items={[
                {
                  label: '回调地址白名单',
                  value: (guide.redirectUris ?? []).length === 0
                    ? <span className="nx-faint">未登记</span>
                    : <TagList values={guide.redirectUris} />,
                },
                {
                  label: '登出回跳白名单',
                  value: (guide.postLogoutRedirectUris ?? []).length === 0
                    ? <span className="nx-faint">未登记</span>
                    : <TagList values={guide.postLogoutRedirectUris} />,
                },
                ...(oidcFamily
                  ? [
                      { label: 'scope', value: <TagList values={guide.scopes} /> },
                      { label: '授权类型', value: <TagList values={guide.grantTypes} /> },
                      { label: '客户端认证方式', value: <TagList values={guide.clientAuthenticationMethods} /> },
                      {
                        label: 'PKCE',
                        value: guide.requireProofKey ? '强制开启（应用侧必须发 code_challenge）' : '未强制',
                      },
                      {
                        label: '同意页',
                        value: guide.requireAuthorizationConsent ? '每次授权都要用户确认' : '不弹同意页',
                      },
                    ]
                  : []),
              ]}
            />
          </SectionPanel>

          <SectionPanel title="应用侧配置步骤" description="按顺序做；每一步都写了做错会看到什么现象">
            <ol style={{ margin: 0, paddingLeft: 18 }}>
              {steps.map((step, index) => (
                <li key={index} style={{ marginBottom: 10 }}>
                  <div style={{ fontSize: 13, fontWeight: 600 }}>{step.title}</div>
                  <Hint style={{ display: 'block', marginTop: 2 }}>{step.detail}</Hint>
                </li>
              ))}
            </ol>
          </SectionPanel>

          {snippets.length > 0 ? (
            <SectionPanel title="可直接复制的片段" description="占位符换成真实值即可执行；域名已经是平台对外地址">
              <Tabs
                size="small"
                items={snippets.map((snippet) => ({
                  key: snippet.key ?? String(snippet.label),
                  label: snippet.label ?? '',
                  children: <JsonBlock value={snippet.code ?? ''} maxHeight={320} />,
                }))}
              />
            </SectionPanel>
          ) : null}

          {troubleshooting.length > 0 ? (
            <SectionPanel title="已经配错了从哪查" description="按这个顺序排，比重配一遍快">
              <ul style={{ margin: 0, paddingLeft: 18 }}>
                {troubleshooting.map((text, index) => (
                  <li key={index} style={{ marginBottom: 6, fontSize: 13 }}>
                    {text}
                  </li>
                ))}
              </ul>
            </SectionPanel>
          ) : null}
        </Space>
      ) : null}
    </Drawer>
  );
}