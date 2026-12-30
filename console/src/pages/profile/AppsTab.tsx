import { useCallback, useEffect, useMemo, useState } from 'react';
import { AppstoreOutlined, ExportOutlined } from '@ant-design/icons';
import { Avatar, Button, Empty, Input, Segmented, Space, Spin, Tag, Tooltip } from 'antd';
import { loadMyApps, type AppPortalItem } from '@/api/app';
import { Hint, SectionPanel, ToneTag } from '@/components/ui';

const UNCATEGORIZED = '__none__';

/** 协议标签沿用应用列表的口径，门户只展示不改写。 */
const PROTOCOL_LABELS: Record<string, string> = {
  OIDC: 'OIDC',
  OAUTH2: 'OAuth 2.0',
  SAML2: 'SAML 2.0',
  CAS: 'CAS',
  JWT: 'JWT',
  FORWARD_AUTH: 'Forward Auth',
};

/**
 * 我的应用门户。
 *
 * <p>后端 {@code AppPortalService} 已经按归属租户 + 启用 + 门户可见 + 协议入口的同一套授权判定
 * 过滤过了，所以这里<b>不再做任何权限推断</b>：列表中出现的每一项都可实际进入。
 * 前端再猜一遍只会与后端漂移，把「看得见进不去」的图标重新放回面板。</p>
 *
 * <p>{@code launchUrl} 为空的应用仍然列出来但禁用按钮：它确实授权给了这个人，
 * 只是管理员还没填主页、协议又不支持 IdP 发起。藏掉它会让用户以为自己的授权丢了。</p>
 */
export function AppsTab() {
  const [items, setItems] = useState<AppPortalItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [keyword, setKeyword] = useState('');
  const [category, setCategory] = useState<string>('all');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setItems(await loadMyApps());
    } catch {
      // 拦截器已提示
      setItems([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const categories = useMemo(() => {
    const named = Array.from(new Set(items.map((item) => item.category?.trim()).filter(Boolean))) as string[];
    named.sort((left, right) => left.localeCompare(right, 'zh-Hans-CN'));
    const options = [{ label: `全部 ${items.length}`, value: 'all' }];
    named.forEach((name) => {
      options.push({ label: `${name} ${items.filter((item) => item.category?.trim() === name).length}`, value: name });
    });
    if (items.some((item) => !item.category?.trim())) {
      options.push({
        label: `未分类 ${items.filter((item) => !item.category?.trim()).length}`,
        value: UNCATEGORIZED,
      });
    }
    return options;
  }, [items]);

  const visible = useMemo(() => {
    const text = keyword.trim().toLowerCase();
    return items.filter((item) => {
      const group = item.category?.trim();
      if (category === UNCATEGORIZED && group) {
        return false;
      }
      if (category !== 'all' && category !== UNCATEGORIZED && group !== category) {
        return false;
      }
      if (!text) {
        return true;
      }
      return [item.name, item.code, item.description].some((field) => field?.toLowerCase().includes(text));
    });
  }, [items, keyword, category]);

  return (
    <SectionPanel
      title="我的应用"
      description="按当前用户的授权列出的业务系统。浏览器中已有登录态，进入多数应用不会再要求输入口令。"
      extra={
        <Button size="small" loading={loading} onClick={() => void load()}>
          刷新
        </Button>
      }
    >
      <Space size={12} wrap style={{ marginBottom: 14 }}>
        <Input.Search
          allowClear
          placeholder="搜索应用名 / 编码 / 描述"
          style={{ width: 260 }}
          value={keyword}
          onChange={(event) => setKeyword(event.target.value)}
        />
        {categories.length > 1 ? (
          <Segmented options={categories} value={category} onChange={(value) => setCategory(value as string)} />
        ) : null}
      </Space>

      {loading ? (
        <div style={{ padding: '48px 0', textAlign: 'center' }}>
          <Spin />
        </div>
      ) : visible.length === 0 ? (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={
            items.length === 0 ? (
              <Space orientation="vertical" size={2}>
                <span>尚无授权给当前用户的应用</span>
                <Hint>需要访问某个业务系统时，请向管理员申请应用授权。</Hint>
              </Space>
            ) : (
              <span>没有匹配的应用，请更换关键词或分类</span>
            )
          }
        />
      ) : (
        <div className="nx-portal-grid">
          {visible.map((item) => (
            <AppCard key={item.id} item={item} />
          ))}
        </div>
      )}
    </SectionPanel>
  );
}

function AppCard({ item }: { item: AppPortalItem }) {
  const launchable = Boolean(item.launchUrl);
  const name = item.name || item.code || `应用 ${item.id}`;

  const open = () => {
    if (!item.launchUrl) {
      return;
    }
    // noopener/noreferrer：目标应用是第三方站点，不能让它拿到 window.opener 反过来操纵本页
    window.open(item.launchUrl, '_blank', 'noopener,noreferrer');
  };

  return (
    <div className="nx-portal-card">
      <div className="nx-portal-card-head">
        <Avatar size={40} shape="square" src={logoSrcOf(item.logo)} icon={<AppstoreOutlined />} />
        <div style={{ minWidth: 0, flex: 1 }}>
          <div className="nx-portal-card-title" title={name}>
            {name}
          </div>
          <Space size={4} wrap style={{ marginTop: 2 }}>
            {item.protocol ? (
              <Tag variant="filled">{PROTOCOL_LABELS[item.protocol] ?? item.protocol}</Tag>
            ) : null}
            {item.launchKind === 'IDP_INITIATED' ? (
              <Tooltip title="由身份平台直接发起单点登录，不需要先在应用侧点登录">
                <ToneTag variant="filled" tone="blue">
                  单点登录
                </ToneTag>
              </Tooltip>
            ) : null}
          </Space>
        </div>
      </div>

      <div className="nx-portal-card-desc">
        {item.description ? item.description : <span className="nx-faint">管理员未填写应用说明</span>}
      </div>

      <div className="nx-portal-card-foot">
        <span className="nx-mono nx-faint" title={item.code}>
          {item.code}
        </span>
        {launchable ? (
          <Button type="primary" size="small" icon={<ExportOutlined />} onClick={open}>
            打开
          </Button>
        ) : (
          <Tooltip title="这个应用没有填主页地址，协议也不支持由平台直接发起登录。你确实有访问权限，请从应用自己的地址进入，或让管理员补上主页。">
            <Button size="small" disabled>
              无法跳转
            </Button>
          </Tooltip>
        )}
      </div>
    </div>
  );
}

/**
 * Logo 只接受可直接放入 {@code <img src>} 的地址。
 *
 * <p>应用配置中该列的提示是「Logo 地址或资产 ID」，但平台没有统一的「资产 ID → 可访问 URL」
 * 前端约定。这里不做猜测：拼接推测出的路径只会得到一张无法加载的图片，回落为图标更合适。</p>
 */
function logoSrcOf(logo?: string): string | undefined {
  const value = logo?.trim();
  if (!value) {
    return undefined;
  }
  return /^https?:\/\//i.test(value) || value.startsWith('/') ? value : undefined;
}