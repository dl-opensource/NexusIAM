import { useCallback, useEffect, useMemo, useState } from 'react';
import { Button, Space, Tag, Tooltip, Typography } from 'antd';
import { useNavigate } from 'react-router-dom';
import { get } from '@/api/client';
import { PageContainer } from '@/components/PageContainer';
import { Hint, MetricGrid, SectionPanel, StatusTag } from '@/components/ui';
import { useSession } from '@/store/session';

interface ExtensionItem {
  type: string;
  label?: string | null;
  available: boolean;
  unavailableReason?: string | null;
  capabilities?: string[] | null;
}

interface ExtensionPoint {
  code: string;
  name: string;
  description?: string | null;
  howToExtend?: string | null;
  configRoute?: string | null;
  configPermission?: string | null;
  items?: ExtensionItem[] | null;
}

const AVAILABILITY_MAP = {
  AVAILABLE: { text: '可用', color: 'success' },
  UNAVAILABLE: { text: '不可用', color: 'warning' },
};

/**
 * 扩展点目录：本平台的扩展位，以及每个位上当前注册的实现。
 *
 * <p>只读。可用性、能力标签与「如何增加一种实现」全部由服务端计算后下发：
 * 这些判定的真源在六个模块各自的注册表中，前端再推导一遍会在新增实现时静默遗漏。</p>
 *
 * <p>刻意不提供上传插件、在线编辑脚本之类的入口：扩展一律通过发版引入。IAM 进程持有签名私钥与主密钥，
 * 向管理员开放任意代码执行路径，等于把「能修改配置」放大为「能在 IAM 中执行任意代码」。
 * 页面顶部明确说明该边界，避免管理员误认为此处可安装插件而反复查找入口。</p>
 */
export default function ExtensionsPage() {
  const navigate = useNavigate();
  const { hasPermission } = useSession();
  const [points, setPoints] = useState<ExtensionPoint[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setPoints((await get<ExtensionPoint[]>('/api/v1/system-configs/extensions')) ?? []);
      setError(null);
    } catch (e) {
      // 拦截器已弹出提示，这里只留一份页面内的状态，避免整页空白让人以为「没有扩展点」
      setError(e instanceof Error ? e.message : '扩展点目录加载失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const stats = useMemo(() => {
    const items = points.flatMap((point) => point.items ?? []);
    const unavailable = items.filter((item) => !item.available).length;
    return { total: items.length, unavailable, available: items.length - unavailable };
  }, [points]);

  return (
    <PageContainer
      title="扩展点"
      description="本平台的插件位：每个位上挂一种实现，决定身份源、登录方式、通知通道与文件存储能接什么。"
      extra={<Button onClick={() => void load()} loading={loading}>刷新</Button>}
    >
      <MetricGrid
        items={[
          { label: '扩展点', value: error ? null : points.length },
          { label: '已注册实现', value: error ? null : stats.total },
          { label: '可用', value: error ? null : stats.available },
          {
            label: '不可用',
            value: error ? null : stats.unavailable,
            tone: stats.unavailable > 0 ? 'warning' : undefined,
            hint: '含刻意未实现的类型',
          },
        ]}
      />

      <div style={{ margin: '14px 0 18px' }}>
        <Hint>
          目录只反映当前进程注册了什么。新增一种实现要实现对应接口并发版，平台不支持运行时上传插件代码——
          IAM 进程持有签名私钥与主密钥，不能给它开任意代码执行的入口。标为「不可用」的分两种：
          本版本没有实现，或有实现但配置还没补齐，每张卡片下方写明了是哪一种。
        </Hint>
      </div>

      {error && points.length === 0 ? (
        <SectionPanel title="目录加载失败">
          <Space orientation="vertical" size={12}>
            <span style={{ color: 'var(--nx-warn)', fontSize: 13 }}>{error}</span>
            <Button onClick={() => void load()} loading={loading}>重试</Button>
          </Space>
        </SectionPanel>
      ) : null}

      {points.map((point) => {
        const items = point.items ?? [];
        const canOpenConfig = point.configPermission ? hasPermission(point.configPermission) : false;
        return (
          <SectionPanel
            key={point.code}
            title={point.name}
            description={point.description}
            extra={
              point.configRoute ? (
                <Tooltip title={canOpenConfig ? '' : `需要 ${point.configPermission} 权限`}>
                  <Typography.Link
                    style={{ fontSize: 12 }}
                    disabled={!canOpenConfig}
                    onClick={() => {
                      if (canOpenConfig && point.configRoute) {
                        navigate(point.configRoute);
                      }
                    }}
                  >
                    去配置
                  </Typography.Link>
                </Tooltip>
              ) : null
            }
          >
            {point.howToExtend ? (
              <div style={{ marginBottom: 12, fontSize: 12, color: 'var(--nx-muted)' }}>
                <span style={{ color: 'var(--nx-faint)' }}>扩展方式：</span>
                {point.howToExtend}
              </div>
            ) : null}

            {items.length === 0 ? (
              <Hint>这个位上当前没有注册任何实现。</Hint>
            ) : (
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
                  gap: 10,
                }}
              >
                {items.map((item) => (
                  <div
                    key={item.type}
                    style={{
                      border: 'var(--nx-line-width, 1px) solid var(--nx-line)',
                      padding: '10px 12px',
                      minWidth: 0,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                      <span style={{ fontSize: 13, fontWeight: 600, minWidth: 0 }}>
                        {item.label || item.type}
                      </span>
                      <StatusTag
                        value={item.available ? 'AVAILABLE' : 'UNAVAILABLE'}
                        map={AVAILABILITY_MAP}
                      />
                    </div>
                    <div className="nx-mono nx-faint" style={{ marginTop: 2, fontSize: 11 }}>
                      {item.type}
                    </div>
                    {(item.capabilities ?? []).length > 0 ? (
                      <Space size={4} wrap style={{ marginTop: 8 }}>
                        {(item.capabilities ?? []).map((capability) => (
                          <Tag key={capability} style={{ marginInlineEnd: 0, fontSize: 11 }}>
                            {capability}
                          </Tag>
                        ))}
                      </Space>
                    ) : null}
                    {item.unavailableReason ? (
                      <div style={{ marginTop: 8, fontSize: 12, color: 'var(--nx-warn)', lineHeight: 1.6 }}>
                        {item.unavailableReason}
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            )}
          </SectionPanel>
        );
      })}
    </PageContainer>
  );
}