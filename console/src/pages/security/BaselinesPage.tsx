import { useCallback, useEffect, useState } from 'react';
import { Alert, Button, Input, InputNumber, Select, type TableColumnsType } from 'antd';
import {
  uebaApi,
  type BaselineBucket,
  type BaselineQuery,
  type BaselineRebuildResult,
  type BucketStat,
  type SubjectBehavior,
} from '@/api/ueba';
import { DataTable } from '@/components/DataTable';
import { PageContainer } from '@/components/PageContainer';
import { SubjectIdField } from '@/components/SubjectIdField';
import {
  ConfirmAction,
  Hint,
  KeyValue,
  MetricGrid,
  RatioBar,
  SectionPanel,
  StatusTag,
  TagList,
  Toolbar,
  type MetricItem,
} from '@/components/ui';
import { usePagedTable } from '@/hooks/usePagedTable';
import { toastError, toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';
import { formatDay, formatTime, relativeTime } from '@/utils/format';

/** BaselineQuery.subjectType 的 @Pattern；主体类型没有目录接口，取值以它为准 */
const SUBJECT_TYPE_MAP: Record<string, string> = {
  USER: '用户',
  SERVICE_ACCOUNT: '服务账号',
  AGENT: 'Agent',
  IP: '来源 IP',
};

/**
 * BaselineQuery.dimension 的 @Pattern。
 *
 * <p>基线维度同样没有目录接口，筛选项只能取自查询条件的正则；
 * 表格里的维度名一律用服务端下发的 {@code dimensionLabel}，前端不复制第二份中文名字典 ——
 * 后端改了叫法，这里跟着变，不会出现「筛选叫一个名、表格叫另一个名」。</p>
 */
const DIMENSION_OPTIONS = [
  { label: '登录时段 LOGIN_HOUR', value: 'LOGIN_HOUR' },
  { label: '登录地点 LOGIN_GEO', value: 'LOGIN_GEO' },
  { label: '使用设备 LOGIN_DEVICE', value: 'LOGIN_DEVICE' },
  { label: '访问频率 LOGIN_FREQ', value: 'LOGIN_FREQ' },
  { label: '资源访问 RESOURCE_ACCESS', value: 'RESOURCE_ACCESS' },
  { label: '工具使用 TOOL_USAGE', value: 'TOOL_USAGE' },
];

/** BaselineVO.usable 由服务端按 UebaConstants.USABLE_CONFIDENCE 判定，前端不复制那个阈值 */
const USABLE_MAP: Record<string, { text: string; color: string }> = {
  USABLE: { text: '可用于判定', color: 'success' },
  INSUFFICIENT: { text: '样本不足', color: 'default' },
};

const SUBJECT_TYPE_OPTIONS = Object.entries(SUBJECT_TYPE_MAP).map(([value, label]) => ({ label, value }));

/**
 * 落到数字输入那一档时的说明。
 *
 * <p>本页的主体类型词表里有 IP，那一类没有可搜的实体表（{@code subjectId} 是 Long，
 * 而 IP 本身是字符串桶键），只能手填；所以不能沿用 {@code SubjectIdField} 的默认措辞——
 * 它承诺「选了类型就能按名字搜」，对 IP 是一句假承诺。</p>
 */
const SUBJECT_FALLBACK_HINT =
  '';

type BaselineFilters = Pick<BaselineQuery, 'subjectType' | 'subjectId' | 'dimension' | 'bucketKey' | 'minConfidence'>;

/** 后端给的是 0-1 的比值；null 与 0 是两回事，前者要显示破折号而不是 0.0% */
function percent(value?: number | null): string {
  return value == null ? '-' : `${(value * 100).toFixed(1)}%`;
}

function decimal(value?: number | null): string {
  return value == null ? '-' : value.toFixed(2);
}

function subjectTypeText(value?: string | null): string {
  return value == null || value === '' ? '-' : (SUBJECT_TYPE_MAP[value] ?? value);
}

const bucketColumns: TableColumnsType<BucketStat> = [
  {
    title: '取值',
    dataIndex: 'label',
    width: 200,
    render: (_, record) => (
      <div>
        <div>{record.label ?? record.bucketKey ?? '-'}</div>
        {record.label != null && record.bucketKey != null && record.label !== record.bucketKey ? (
          <Hint>
            <span className="nx-mono">{record.bucketKey}</span>
          </Hint>
        ) : null}
      </div>
    ),
  },
  { title: '样本数', dataIndex: 'sampleCount', width: 90, render: (value?: number) => value ?? '-' },
  { title: '占比', dataIndex: 'share', width: 112, render: (value?: number) => <RatioBar value={value} /> },
  { title: '日均频次', dataIndex: 'frequencyPerDay', width: 100, render: (value?: number) => decimal(value) },
  { title: '首次出现', dataIndex: 'firstSeenAt', width: 120, render: (value?: string) => formatDay(value) },
  { title: '最近出现', dataIndex: 'lastSeenAt', width: 120, render: (value?: string) => formatDay(value) },
  { title: '置信度', dataIndex: 'confidence', width: 112, render: (value?: number) => <RatioBar value={value} /> },
];

/**
 * 画像里一个维度的桶分布。
 *
 * <p>排序交给服务端：时段按小时升序，其余按样本数降序，前端再排一次只会打乱它的语义。
 * 空列表是正常状态而不是错误 —— 例如非 Agent 主体的工具维度恒为空。</p>
 */
function BucketBlock({
  title,
  note,
  stats,
  emptyText,
}: {
  title: string;
  note?: string;
  stats?: BucketStat[];
  emptyText: string;
}) {
  return (
    <div style={{ marginTop: 16 }}>
      <Hint>{note ? `${title}（${note}）` : title}</Hint>
      <div style={{ marginTop: 6 }}>
        <DataTable<BucketStat>
          size="small"
          rowKey="bucketKey"
          columns={bucketColumns}
          source={{ records: stats ?? [], loading: false, pagination: false }}
          locale={{ emptyText: <div className="nx-empty">{emptyText}</div> }}
        />
      </div>
    </div>
  );
}

/**
 * 行为基线：UEBA 检测的前置数据。
 *
 * <p>「零告警」有两种相反的解释：真的没有异常，或者基线根本没建起来、
 * 所有依赖基线的检测都静默跳过了。所以页面把「最近一次计算时间」「样本不足的主体」
 * 「审计回溯是否被截断」放在最前面 —— 它们决定了告警数能不能被信任。</p>
 */
export default function BaselinesPage() {
  const { hasPermission } = useSession();
  const canWrite = hasPermission('ueba:write');

  const [lastComputedAt, setLastComputedAt] = useState<string | null>(null);
  /** 读不到与「从没算过」是两回事：前者是接口失败，后者是一个确定的业务事实 */
  const [lastComputedFailed, setLastComputedFailed] = useState(false);

  const [rebuildSubjectId, setRebuildSubjectId] = useState<number | undefined>(undefined);
  const [rebuildSubjectType, setRebuildSubjectType] = useState<string | undefined>(undefined);
  const [rebuild, setRebuild] = useState<BaselineRebuildResult | null>(null);

  const [profileSubjectId, setProfileSubjectId] = useState<number | undefined>(undefined);
  const [profileSubjectType, setProfileSubjectType] = useState<string | undefined>(undefined);
  const [profile, setProfile] = useState<SubjectBehavior | null>(null);
  const [profileLoading, setProfileLoading] = useState(false);

  const [draft, setDraft] = useState<BaselineFilters>({});
  const table = usePagedTable<BaselineBucket, BaselineQuery>((query) => uebaApi.baselines(query), { pageSize: 20 });

  const loadLastComputedAt = useCallback(() => {
    uebaApi
      .lastComputedAt()
      .then((value) => {
        setLastComputedAt(value ?? null);
        setLastComputedFailed(false);
      })
      .catch(() => {
        setLastComputedAt(null);
        setLastComputedFailed(true);
      });
  }, []);

  useEffect(() => {
    loadLastComputedAt();
  }, [loadLastComputedAt]);

  const loadProfile = async (subjectId?: number, subjectType?: string) => {
    if (subjectId == null) {
      toastError('请先选择主体：画像按单个主体查询，服务端不接受空主体');
      return;
    }
    setProfileLoading(true);
    try {
      const data = await uebaApi.subjectProfile(subjectId, subjectType);
      setProfile(data ?? null);
      toastSuccess('已加载主体行为画像');
    } catch {
      // 拦截器已弹出错误提示；同时清除上一次的画像，避免把其他主体的数据当作本次查询结果
      setProfile(null);
    } finally {
      setProfileLoading(false);
    }
  };

  const runRebuild = async () => {
    try {
      // 不给主体 ID 时服务端走 rebuildTenant，会完全忽略 subjectType，带上去也没有意义
      const result = await uebaApi.rebuild(
        rebuildSubjectId,
        rebuildSubjectId == null ? undefined : rebuildSubjectType,
      );
      setRebuild(result ?? null);
      toastSuccess(result?.enabled === false ? 'UEBA 总开关已关闭，未执行重建' : '基线重建完成');
      loadLastComputedAt();
      await table.reload();
    } catch {
      // 拦截器已提示；保留上次结果，便于对照
    }
  };

  const rebuildMetrics: MetricItem[] = rebuild
    ? [
        { label: '学习窗口（天）', value: rebuild.windowDays },
        { label: '回溯审计记录', value: rebuild.auditRecordsScanned },
        { label: '参与主体', value: rebuild.subjects },
        { label: '基线可用主体', value: rebuild.subjectsReady },
        {
          label: '样本不足主体',
          value: rebuild.subjectsInsufficient,
          tone: (rebuild.subjectsInsufficient ?? 0) > 0 ? 'warning' : undefined,
          hint: '样本量没达到配置下限的主体，暂时不参与异常判定',
        },
        { label: '写入基线桶', value: rebuild.bucketsWritten },
        { label: '清理过期桶', value: rebuild.bucketsPurged },
        { label: '耗时（毫秒）', value: rebuild.elapsedMs },
      ]
    : [];

  const profileMetrics: MetricItem[] = profile
    ? [
        { label: '学习窗口（天）', value: profile.windowDays },
        { label: '窗口内成功登录', value: profile.totalLogins },
        { label: '日均登录均值', value: decimal(profile.dailyLoginMean) },
        { label: '日均登录标准差', value: decimal(profile.dailyLoginStddev) },
        { label: '日均登录 P95', value: decimal(profile.dailyLoginP95) },
        { label: '画像置信度', value: percent(profile.confidence), ratio: profile.confidence },
      ]
    : [];

  const columns: TableColumnsType<BaselineBucket> = [
    {
      title: '主体',
      dataIndex: 'subjectId',
      width: 160,
      render: (_, record) => (
        <div>
          <div>{subjectTypeText(record.subjectType)}</div>
          <Hint>
            <span className="nx-mono">ID {record.subjectId ?? '-'}</span>
          </Hint>
        </div>
      ),
    },
    {
      title: '维度',
      dataIndex: 'dimensionLabel',
      width: 160,
      render: (_, record) => (
        <div>
          <div>{record.dimensionLabel ?? record.dimension ?? '-'}</div>
          <Hint>
            <span className="nx-mono">{record.dimension}</span>
          </Hint>
        </div>
      ),
    },
    {
      title: '取值',
      dataIndex: 'bucketLabel',
      width: 210,
      render: (_, record) => (
        <div>
          <div>{record.bucketLabel ?? record.bucketKey ?? '-'}</div>
          {record.bucketLabel != null && record.bucketKey != null && record.bucketLabel !== record.bucketKey ? (
            <Hint>
              <span className="nx-mono">{record.bucketKey}</span>
            </Hint>
          ) : null}
        </div>
      ),
    },
    { title: '样本数', dataIndex: 'sampleCount', width: 90, render: (value?: number) => value ?? '-' },
    {
      title: '日均次数（均值 ± 标准差）',
      key: '__mean',
      width: 190,
      render: (_, record) =>
        record.mean == null ? '-' : `${decimal(record.mean)} ± ${decimal(record.stddev)}`,
    },
    { title: 'P50', dataIndex: 'p50', width: 80, render: (value?: number) => decimal(value) },
    { title: 'P95', dataIndex: 'p95', width: 80, render: (value?: number) => decimal(value) },
    { title: '日均频次', dataIndex: 'frequencyPerDay', width: 100, render: (value?: number) => decimal(value) },
    {
      title: '置信度',
      dataIndex: 'confidence',
      width: 200,
      render: (_, record) => (
        <RatioBar
          value={record.confidence}
          tone={record.usable === true ? 'success' : 'warning'}
          extra={<StatusTag value={record.usable === true ? 'USABLE' : 'INSUFFICIENT'} map={USABLE_MAP} />}
        />
      ),
    },
    {
      title: '首次 / 最近出现',
      key: '__seen',
      width: 180,
      render: (_, record) => (
        <div>
          <div>{formatDay(record.firstSeenAt)}</div>
          <Hint>{record.lastSeenAt == null ? '最近：-' : `最近：${relativeTime(record.lastSeenAt)}`}</Hint>
        </div>
      ),
    },
    { title: '计算时间', dataIndex: 'computedAt', width: 170, render: (value?: string) => formatTime(value) },
    {
      title: '操作',
      key: '__actions',
      fixed: 'right',
      width: 110,
      render: (_, record) => (
        <Button
          type="link"
          size="small"
          onClick={() => {
            if (record.subjectId == null) {
              toastError('该行没有主体 ID，无法定位画像');
              return;
            }
            setProfileSubjectId(record.subjectId);
            setProfileSubjectType(record.subjectType);
            void loadProfile(record.subjectId, record.subjectType);
          }}
        >
          查看画像
        </Button>
      ),
    },
  ];

  return (
    <PageContainer
      title="行为基线"
      description="每个主体在时段、地点、设备、频率、资源与工具六个维度上的常态分布。基线未建立时，依赖它的检测会静默跳过"
      extra={
        <Button
          onClick={() => {
            loadLastComputedAt();
            void table.reload();
          }}
        >
          刷新
        </Button>
      }
    >
      <SectionPanel
        title="基线状态与重建"
        description="夜间任务按配置的窗口自动重算；新账号入网或基线过期时可在这里手动触发"
      >
        {lastComputedFailed ? (
          <Alert
            type="warning"
            showIcon
            title="基线计算时间读取失败"
            description="接口没有返回结果，无法判断基线的新旧。可能是权限不足或后端不可用，请刷新重试。"
          />
        ) : lastComputedAt == null ? (
          <Alert
            type="warning"
            showIcon
            title="本租户还没有计算过任何基线"
            description="依赖基线的检测（不可能旅行、新地理位置、新设备、非常规时间登录、访问频率异常、Agent 行为异常）在基线建立前一律静默跳过，不产生告警，此时「零告警」不代表安全。请执行一次重建，或等待夜间任务。"
          />
        ) : (
          <KeyValue
            columns={2}
            items={[
              { label: '最近一次基线计算', value: formatTime(lastComputedAt) },
              { label: '距今', value: relativeTime(lastComputedAt) },
            ]}
          />
        )}

        <div style={{ marginTop: 14 }}>
          <Toolbar>
            <Select
              allowClear
              placeholder="主体类型（留空按 USER 处理）"
              style={{ width: 220 }}
              options={SUBJECT_TYPE_OPTIONS}
              value={rebuildSubjectType}
              onChange={(value) => {
                setRebuildSubjectType(value);
                // 换类型就是换一张实体表，上一个主体在新表里指向的是无关的另一行
                setRebuildSubjectId(undefined);
              }}
            />
            <SubjectIdField
              subjectType={rebuildSubjectType}
              value={rebuildSubjectId}
              onChange={(next) => setRebuildSubjectId(next)}
              style={{ width: 240 }}
              placeholder="选择主体（留空 = 重算整个租户）"
              fallbackHint={SUBJECT_FALLBACK_HINT}
            />
            {canWrite ? (
              <ConfirmAction
                danger={false}
                size="medium"
                type="default"
                okText="开始重建"
                title={
                  rebuildSubjectId == null
                    ? '重算整个租户的行为基线？'
                    : `重算主体 ${rebuildSubjectId} 的行为基线？`
                }
                description="重建同步执行：不给主体 ID 时会回溯整个租户在学习窗口内的全部登录、访问与工具调用审计记录，可能耗时数十秒，期间请不要离开本页。窗口内消失的桶会被清理；审计回溯被上限截断时跳过清理，避免把「没扫到」当成「不再出现」。网关超时断开后服务端仍会跑完，稍后刷新即可看到新的计算时间。"
                onConfirm={runRebuild}
              >
                重建基线
              </ConfirmAction>
            ) : (
              <Hint>重建基线需要 ueba:write 权限</Hint>
            )}
            <div style={{ flex: 1 }} />
            {rebuild ? <Button onClick={() => setRebuild(null)}>清空结果</Button> : null}
          </Toolbar>
          <div style={{ marginTop: 8 }}>
            <Hint>
              留空主体时重算整个租户，服务端忽略主体类型；
              选了主体则只重算它，主体类型留空按 USER 处理。
              类型与实际不符（如服务账号或 Agent）会得到「参与主体 0」，而不是报错。
            </Hint>
          </div>
        </div>

        {rebuild == null ? (
          <div style={{ marginTop: 14 }}>
            <Hint>
              还没有执行过重建。结果会给出扫描记录数、覆盖主体数、写入桶数与是否被上限截断，
              用于判断「零告警」是否可信。
            </Hint>
          </div>
        ) : (
          <div style={{ marginTop: 16 }}>
            {rebuild.enabled === false ? (
              <Alert
                type="error"
                showIcon
                style={{ marginBottom: 12 }}
                title="UEBA 总开关已关闭"
                description="服务端 nexusiam.ueba.enabled = false：本次调用直接返回，未回溯任何审计记录，计数全为 0，基线没有变化。需运维打开总开关后重新执行。"
              />
            ) : null}
            {rebuild.scanTruncated ? (
              <Alert
                type="warning"
                showIcon
                style={{ marginBottom: 12 }}
                title="审计回溯被上限截断，基线不完整"
                description="本次只扫描了 nexusiam.ueba.max-scan-records-per-tenant 限额内的记录，并跳过了过期桶清理。请用「指定主体 ID」分批重建，或调大扫描上限后重跑。"
              />
            ) : null}
            {rebuild.enabled !== false && !rebuild.scanTruncated && (rebuild.subjects ?? 0) === 0 ? (
              <Alert
                type="info"
                showIcon
                style={{ marginBottom: 12 }}
                title="本次没有任何主体参与学习"
                description="学习窗口内没有符合条件的成功登录、SSO 访问或 Agent 工具调用记录。若指定了主体 ID，请确认主体类型与实际类型一致。"
              />
            ) : null}
            <MetricGrid items={rebuildMetrics} />
            <div style={{ marginTop: 14 }}>
              <KeyValue
                columns={3}
                items={[
                  { label: '学习窗口起点', value: formatTime(rebuild.from) },
                  { label: '学习窗口终点', value: formatTime(rebuild.to) },
                  { label: '完成时间', value: formatTime(rebuild.completedAt) },
                ]}
              />
            </div>
            <div style={{ marginTop: 16 }}>
              <Hint>样本量不足的主体（最多列出前 50 个）</Hint>
              <div style={{ marginTop: 6 }}>
                {(rebuild.insufficientSubjects?.length ?? 0) === 0 ? (
                  <Hint>没有样本量不足的主体：参与学习的主体都达到了可用置信度。</Hint>
                ) : (
                  <TagList values={rebuild.insufficientSubjects} max={50} />
                )}
              </div>
            </div>
          </div>
        )}
      </SectionPanel>

      <SectionPanel
        title="主体行为画像"
        description="把一个主体的常用时段、地点、设备、资源与工具聚合成一屏，回答「他平时是怎么登录的」"
      >
        <Toolbar>
          <Select
            allowClear
            placeholder="主体类型（留空按 USER 处理）"
            style={{ width: 220 }}
            options={SUBJECT_TYPE_OPTIONS}
            value={profileSubjectType}
            onChange={(value) => {
              setProfileSubjectType(value);
              // 换类型就是换一张实体表，上一个主体在新表里指向的是无关的另一行
              setProfileSubjectId(undefined);
            }}
          />
          <SubjectIdField
            subjectType={profileSubjectType}
            value={profileSubjectId}
            onChange={(next) => setProfileSubjectId(next)}
            style={{ width: 240 }}
            placeholder="选择主体（必填）"
            fallbackHint={SUBJECT_FALLBACK_HINT}
          />
          <Button
            type="primary"
            loading={profileLoading}
            onClick={() => void loadProfile(profileSubjectId, profileSubjectType)}
          >
            查询画像
          </Button>
          {profile ? <Button onClick={() => setProfile(null)}>清空</Button> : null}
          <div style={{ flex: 1 }} />
          <Hint>类型与主体实际类型不一致时，服务端返回的是空画像而不是报错</Hint>
        </Toolbar>

        {profile == null ? (
          <div style={{ marginTop: 14 }}>
            <Hint>
              选好主体后点「查询画像」，或在基线明细里点某一行的「查看画像」。
            </Hint>
          </div>
        ) : (profile.totalLogins ?? 0) === 0 ? (
          <div style={{ marginTop: 16 }}>
            <Alert
              type="info"
              showIcon
              title="该主体还没有行为基线"
              description="学习窗口内没有它的成功登录记录，或本租户基线尚未计算。新账号需等夜间任务或手动重建后才有画像；在此之前依赖基线的检测对它静默跳过。"
            />
            <div style={{ marginTop: 14 }}>
              <KeyValue
                columns={3}
                items={[
                  { label: '主体类型', value: subjectTypeText(profile.subjectType) },
                  {
                    label: '主体 ID',
                    value: <span className="nx-mono">{profile.subjectId ?? '-'}</span>,
                  },
                  { label: '学习窗口（天）', value: profile.windowDays ?? '-' },
                  { label: '基线计算时间', value: formatTime(profile.computedAt) },
                ]}
              />
            </div>
          </div>
        ) : (
          <div style={{ marginTop: 16 }}>
            <MetricGrid items={profileMetrics} />
            <div style={{ marginTop: 14 }}>
              <KeyValue
                columns={3}
                items={[
                  { label: '主体类型', value: subjectTypeText(profile.subjectType) },
                  {
                    label: '主体 ID',
                    value: <span className="nx-mono">{profile.subjectId ?? '-'}</span>,
                  },
                  {
                    label: '频率基线可用',
                    value: profile.frequencyBaselineUsable
                      ? '是'
                      : '否（样本量不足，频率类检测不会据此判定异常）',
                  },
                  { label: '首次被观测到', value: formatTime(profile.firstSeenAt) },
                  { label: '最近一次活动', value: formatTime(profile.lastSeenAt) },
                  { label: '基线计算时间', value: formatTime(profile.computedAt) },
                ]}
              />
            </div>
            <BucketBlock
              title="常用登录时段"
              note="按小时升序，桶键 H00-H23"
              stats={profile.usualHours}
              emptyText="没有登录时段样本"
            />
            <BucketBlock
              title="常用登录地点"
              note="按样本数降序，桶键为国家/地区码，内网记为 LAN"
              stats={profile.usualGeos}
              emptyText="没有登录地点样本：审计记录里没有可解析的来源 IP 或地理位置"
            />
            <BucketBlock
              title="常用设备"
              note="按样本数降序，桶键为设备指纹"
              stats={profile.usualDevices}
              emptyText="没有设备样本：登录时没有携带可用的设备指纹"
            />
            <BucketBlock
              title="常用访问资源"
              note="按样本数降序，来自 SSO 发起与令牌签发事件"
              stats={profile.usualResources}
              emptyText="没有资源访问样本：窗口内该主体没有发起过 SSO 或取得过令牌"
            />
            <BucketBlock
              title="常用工具"
              note="仅 Agent 主体有值，按样本数降序"
              stats={profile.usualTools}
              emptyText="没有工具调用样本：非 Agent 主体这一维度恒为空"
            />
          </div>
        )}
      </SectionPanel>

      <SectionPanel
        title="基线明细"
        description="一行 = 一个主体在一个维度上的一个取值；按主体、维度升序，同维度内按样本数降序"
      >
        <Toolbar>
          <Select
            allowClear
            placeholder="主体类型"
            style={{ width: 150 }}
            options={SUBJECT_TYPE_OPTIONS}
            value={draft.subjectType}
            onChange={(value) => setDraft({ ...draft, subjectType: value, subjectId: undefined })}
          />
          <SubjectIdField
            subjectType={draft.subjectType}
            value={draft.subjectId}
            onChange={(next) => setDraft({ ...draft, subjectId: next })}
            style={{ width: 200 }}
            placeholder="主体"
            fallbackHint={SUBJECT_FALLBACK_HINT}
          />
          <Select
            allowClear
            placeholder="基线维度"
            style={{ width: 220 }}
            options={DIMENSION_OPTIONS}
            value={draft.dimension}
            onChange={(value) => setDraft({ ...draft, dimension: value })}
          />
          <Input
            allowClear
            placeholder="桶键精确匹配，如 H07 / CN"
            style={{ width: 210 }}
            value={draft.bucketKey ?? ''}
            onChange={(event) => setDraft({ ...draft, bucketKey: event.target.value })}
            onPressEnter={() => table.setQuery({ ...draft })}
          />
          <InputNumber
            min={0}
            max={1}
            step={0.05}
            placeholder="最低置信度 0-1"
            style={{ width: 160 }}
            value={draft.minConfidence}
            onChange={(value) => setDraft({ ...draft, minConfidence: value ?? undefined })}
          />
          <Button type="primary" onClick={() => table.setQuery({ ...draft })}>
            查询
          </Button>
          <Button
            onClick={() => {
              setDraft({});
              table.resetQuery();
            }}
          >
            重置
          </Button>
          <div style={{ flex: 1 }} />
          <Hint>不支持关键字模糊匹配，只能按主体、维度与桶键精确检索</Hint>
        </Toolbar>

        <DataTable<BaselineBucket>
          rowKey="id"
          columns={columns}
          source={table}
          locale={{
            emptyText: (
              <div className="nx-empty">
                没有符合条件的基线桶。基线由夜间任务或手动重建写入，本租户从没算过基线时这里就是空的。
              </div>
            ),
          }}
        />
      </SectionPanel>
    </PageContainer>
  );
}
