import { useEffect, useRef, useState, type ReactNode } from 'react';
import { Button, Col, Drawer, Input, InputNumber, Row, Select, Space, Steps, type TableColumnsType } from 'antd';
import {
  ArrowDownOutlined,
  ArrowUpOutlined,
  DeleteOutlined,
  ExclamationCircleOutlined,
  PlusOutlined,
} from '@ant-design/icons';
import { get, patch } from '@/api/client';
import { CrudPage, type CrudConfig, type CrudField } from '@/components/CrudPage';
import { DataTable } from '@/components/DataTable';
import { RoleMultiSelect, RoleSelect } from '@/components/EntitySelects';
import { OrgTreeSelect } from '@/components/OrgTreeSelect';
import { PersonMultiSelect } from '@/components/PersonSelect';
import { Hint, JsonBlock, TagList } from '@/components/ui';
import { toastSuccess } from '@/store/feedback';
import { useSession } from '@/store/session';

/** com.nexusiam.governance.dto.ApprovalFlowSaveRequest 里的 matchConditions */
interface ApprovalMatchConditions {
  riskLevels?: string[];
  grantTypes?: string[];
  subjectTypes?: string[];
  roleIds?: number[];
  minDurationMinutes?: number;
  maxDurationMinutes?: number;
  resourcePatterns?: string[];
}

/** com.nexusiam.governance.dto.ApprovalStep；step 序号在提交时按数组下标重新编排 */
interface ApprovalStep {
  step?: number;
  name?: string;
  approverType?: string;
  approverIds?: number[];
  roleId?: number;
  roleCode?: string;
  orgId?: number;
  approveMode?: string;
  timeoutMinutes?: number;
  timeoutAction?: string;
}

/** com.nexusiam.governance.vo.ApprovalFlowVO */
interface ApprovalFlow {
  id: number;
  code?: string;
  name?: string;
  businessType?: string;
  matchConditions?: ApprovalMatchConditions;
  steps?: ApprovalStep[];
  autoApproveRules?: unknown[];
  timeoutMinutes?: number;
  timeoutAction?: string;
  notifyChannels?: string;
  priority?: number;
  status?: string;
  stepCount?: number;
  platform?: boolean;
  runningTasks?: number;
  createdAt?: string;
  updatedAt?: string;
}

const BUSINESS_TYPE_OPTIONS = [
  { label: '临时权限申请', value: 'TEMP_PERMISSION' },
  { label: '访问审查处置', value: 'ACCESS_REVIEW' },
  { label: '角色变更', value: 'ROLE_CHANGE' },
];

const BUSINESS_TYPE_TEXT: Record<string, string> = {
  TEMP_PERMISSION: '临时权限申请',
  ACCESS_REVIEW: '访问审查处置',
  ROLE_CHANGE: '角色变更',
};

const STATUS_OPTIONS = [
  { label: '启用', value: 'ACTIVE' },
  { label: '停用', value: 'DISABLED' },
];

const TIMEOUT_ACTION_OPTIONS = [
  { label: '超时驳回', value: 'REJECT' },
  { label: '超时升级到下一节点', value: 'ESCALATE' },
  { label: '超时自动通过', value: 'AUTO_APPROVE' },
];

const TIMEOUT_ACTION_TEXT: Record<string, string> = {
  REJECT: '超时驳回',
  ESCALATE: '超时升级',
  AUTO_APPROVE: '超时自动通过',
};

const APPROVER_TYPE_OPTIONS = [
  { label: '指定人', value: 'USER' },
  { label: '角色的全部生效成员', value: 'ROLE' },
  { label: '组织负责人', value: 'ORG_LEADER' },
  { label: '名义审批人的受托人', value: 'DELEGATE' },
];

const APPROVER_TYPE_TEXT: Record<string, string> = {
  USER: '指定人',
  ROLE: '角色成员',
  ORG_LEADER: '组织负责人',
  DELEGATE: '受托人',
};

const APPROVE_MODE_OPTIONS = [
  { label: '或签（任一人通过即过节点）', value: 'ANY' },
  { label: '会签（全部通过才过节点）', value: 'ALL' },
];

const APPROVE_MODE_TEXT: Record<string, string> = { ANY: '或签', ALL: '会签' };

const RISK_LEVEL_OPTIONS = [
  { label: '低', value: 'LOW' },
  { label: '中', value: 'MEDIUM' },
  { label: '高', value: 'HIGH' },
  { label: '严重', value: 'CRITICAL' },
];

const GRANT_TYPE_OPTIONS = [
  { label: '角色', value: 'ROLE' },
  { label: '权限点', value: 'PERMISSION' },
  { label: '资源', value: 'RESOURCE' },
];

const SUBJECT_TYPE_OPTIONS = [
  { label: '用户', value: 'USER' },
  { label: '用户组', value: 'GROUP' },
  { label: '组织', value: 'ORG' },
  { label: '服务账号', value: 'SERVICE_ACCOUNT' },
  { label: 'Agent', value: 'AGENT' },
];

/** 命中条件在表单里是平铺字段，提交前收拢成 matchConditions 对象 */
const CONDITION_FIELDS = [
  'riskLevels',
  'grantTypes',
  'subjectTypes',
  'roleIds',
  'minDurationMinutes',
  'maxDurationMinutes',
  'resourcePatterns',
] as const;

function toList(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    return raw.map((item) => String(item)).filter((item) => item !== '');
  }
  if (typeof raw === 'string') {
    return raw
      .split(',')
      .map((item) => item.trim())
      .filter((item) => item !== '');
  }
  return [];
}

const fields: CrudField[] = [
  {
    name: 'code',
    label: '流程编码',
    required: true,
    readonlyOnEdit: true,
    placeholder: '如 JIT_HIGH_RISK',
    tooltip: '租户内唯一，创建后不可修改',
  },
  { name: 'name', label: '流程名称', required: true, placeholder: '如 高风险临时权限三级审批' },
  {
    name: 'businessType',
    label: '触发业务',
    type: 'select',
    options: BUSINESS_TYPE_OPTIONS,
    initialValue: 'TEMP_PERMISSION',
    tooltip: '决定这条流程被什么业务发起：临时权限申请、访问审查处置，还是角色变更',
  },
  { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, initialValue: 'ACTIVE' },
  {
    name: 'priority',
    label: '优先级',
    type: 'number',
    initialValue: 100,
    tooltip: '数字越小优先级越高；同一触发业务下按优先级升序匹配，命中第一条即停',
  },
  {
    name: 'timeoutMinutes',
    label: '节点默认超时（分钟）',
    type: 'number',
    initialValue: 1440,
    tooltip: '单个节点可各自覆盖；1440 = 1 天',
  },
  {
    name: 'timeoutAction',
    label: '默认超时动作',
    type: 'select',
    options: TIMEOUT_ACTION_OPTIONS,
    initialValue: 'REJECT',
    tooltip: '升级：超时后交给下一节点，末节点则驳回；自动通过：超时即视为通过，只应配给低风险流程',
  },
  {
    name: 'notifyChannels',
    label: '通知渠道',
    initialValue: 'INBOX,EMAIL',
    placeholder: 'INBOX,EMAIL',
    tooltip: '逗号分隔；INBOX=站内信，EMAIL=邮件，SMS=短信',
  },
  {
    name: 'steps',
    label: '审批节点',
    span: 24,
    required: true,
    /*
     * 新增时先给一个空节点，省去「先点新增再填」的一步。
     *
     * 该初值必须通过字段声明而不是编辑器的挂载 effect 提供：CrudPage 用 setFieldsValue 回填初值，
     * 不触发 onValuesChange；组件自己在挂载时 onChange 会被记成「用户改过表单」，
     * 于是一个字都没填的新增窗口，点取消也要先答一句「放弃未保存的修改？」。
     */
    initialValue: [{ approverType: 'USER', approveMode: 'ANY' }],
    component: <StepsEditor />,
    tooltip: '按顺序流转；节点序号在提交时按当前排列自动重编为 1..N',
  },
  {
    name: 'riskLevels',
    label: '命中条件 · 风险等级',
    type: 'multiselect',
    options: RISK_LEVEL_OPTIONS,
    tooltip: '命中条件之间是 AND，全部留空表示该触发业务的兜底流程',
  },
  {
    name: 'grantTypes',
    label: '命中条件 · 授权类型',
    type: 'multiselect',
    options: GRANT_TYPE_OPTIONS,
  },
  {
    name: 'subjectTypes',
    label: '命中条件 · 主体类型',
    type: 'multiselect',
    options: SUBJECT_TYPE_OPTIONS,
  },
  {
    name: 'roleIds',
    label: '命中条件 · 角色',
    tooltip:
      '仅当申请的授权类型是角色时参与比较：申请的那个角色必须在这里面，流程才命中。留空表示不按角色过滤',
    component: <RoleMultiSelect placeholder="选择角色，留空 = 不按角色过滤" />,
  },
  { name: 'minDurationMinutes', label: '命中条件 · 时长下限（分钟）', type: 'number' },
  { name: 'maxDurationMinutes', label: '命中条件 · 时长上限（分钟）', type: 'number' },
  {
    name: 'resourcePatterns',
    label: '命中条件 · 资源前缀',
    span: 24,
    placeholder: 'db:prod:*,oss:backup:*',
    tooltip: '多个用英文逗号分隔，支持尾部 * 通配',
  },
  {
    name: 'autoApproveRules',
    label: '低风险自动通过规则',
    type: 'json',
    jsonShape: 'array',
    span: 24,
    placeholder: '[{"name":"低风险短时直通","riskLevels":["LOW"],"maxDurationMinutes":240,"requireOnBehalfOf":true}]',
    tooltip:
      '数组，命中任意一条则整单自动通过；可用字段 name、riskLevels、grantTypes、roleIds、maxDurationMinutes、requireOnBehalfOf。留空表示不启用自动通过',
  },
];

/**
 * 审批流定义。
 *
 * <p>流程主体与命中条件是标准 CRUD，交给 CrudPage；唯一特殊的是有序节点数组 —— 用一个受控的
 * 结构化编辑器（StepsEditor）挂在 fields[].component 上，而不是让管理员手写一段 JSON。
 * 节点里"审批人怎么定"随 approverType 变化，提交前按类型只保留相关字段，否则后端会拿到
 * 一份自相矛盾的配置（比如 ROLE 节点上仍保留一串 approverIds）。</p>
 */
export default function ApprovalFlowsPage() {
  const { isPlatformAdmin } = useSession();
  const [stepsOf, setStepsOf] = useState<{ id: number; name?: string } | null>(null);

  /** 平台下发（tenant_id=0）的流程：后端 GovTenants.canMutate 只放行平台管理员，这里用同一判据。 */
  const writable = (record: ApprovalFlow) => record.platform !== true || isPlatformAdmin;

  const config: CrudConfig<ApprovalFlow> = {
    title: '审批流定义',
    description:
      '按业务类型与命中条件决定谁审、几级审、会签还是或签、超时怎么办；平台级下发的流程对租户只读，只有平台管理员能修改',
    api: '/api/v1/approval-flows',
    permission: { write: 'approval:write', delete: 'approval:delete' },
    rowEditable: writable,
    rowDeletable: writable,
    columns: [
      { title: '流程编码', dataIndex: 'code', width: 170, mono: true },
      { title: '流程名称', dataIndex: 'name', width: 200 },
      {
        title: '触发业务',
        dataIndex: 'businessType',
        width: 130,
        render: (value) => <Hint>{BUSINESS_TYPE_TEXT[String(value)] ?? String(value ?? '-')}</Hint>,
      },
      { title: '节点数', dataIndex: 'stepCount', width: 80 },
      { title: '优先级', dataIndex: 'priority', width: 80 },
      {
        title: '默认超时',
        dataIndex: 'timeoutMinutes',
        width: 110,
        render: (value) => (value == null ? <span className="nx-faint">-</span> : `${String(value)} 分钟`),
      },
      {
        title: '超时动作',
        dataIndex: 'timeoutAction',
        width: 110,
        render: (value) => <Hint>{TIMEOUT_ACTION_TEXT[String(value)] ?? String(value ?? '-')}</Hint>,
      },
      {
        title: '通知渠道',
        dataIndex: 'notifyChannels',
        width: 160,
        render: (value) => (
          <TagList
            values={String(value ?? '')
              .split(',')
              .map((item) => item.trim())
              .filter((item) => item !== '')}
            max={3}
          />
        ),
      },
      { title: '在途实例', dataIndex: 'runningTasks', width: 90 },
      {
        title: '来源',
        dataIndex: 'platform',
        width: 90,
        render: (value) => (value === true ? <Hint>平台下发</Hint> : '本租户'),
      },
      { title: '状态', dataIndex: 'status', width: 90, status: true },
      { title: '更新时间', dataIndex: 'updatedAt', width: 170, time: true },
    ],
    filters: [
      { name: 'businessType', label: '触发业务', type: 'select', options: BUSINESS_TYPE_OPTIONS, width: 160 },
      { name: 'status', label: '状态', type: 'select', options: STATUS_OPTIONS, width: 120 },
      { name: 'timeoutAction', label: '超时动作', type: 'select', options: TIMEOUT_ACTION_OPTIONS, width: 180 },
    ],
    fields,
    transform: (values) => {
      const body: Record<string, unknown> = { ...values };
      const conditions: Record<string, unknown> = {};
      const riskLevels = toList(body.riskLevels);
      if (riskLevels.length > 0) {
        conditions.riskLevels = riskLevels;
      }
      const grantTypes = toList(body.grantTypes);
      if (grantTypes.length > 0) {
        conditions.grantTypes = grantTypes;
      }
      const subjectTypes = toList(body.subjectTypes);
      if (subjectTypes.length > 0) {
        conditions.subjectTypes = subjectTypes;
      }
      const resourcePatterns = toList(body.resourcePatterns);
      if (resourcePatterns.length > 0) {
        conditions.resourcePatterns = resourcePatterns;
      }
      const roleIds = toList(body.roleIds)
        .map(Number)
        .filter((id) => Number.isFinite(id));
      if (roleIds.length > 0) {
        conditions.roleIds = roleIds;
      }
      if (body.minDurationMinutes != null) {
        conditions.minDurationMinutes = body.minDurationMinutes;
      }
      if (body.maxDurationMinutes != null) {
        conditions.maxDurationMinutes = body.maxDurationMinutes;
      }
      body.matchConditions = Object.keys(conditions).length > 0 ? conditions : null;
      CONDITION_FIELDS.forEach((name) => {
        delete body[name];
      });
      const steps = Array.isArray(body.steps) ? (body.steps as ApprovalStep[]) : [];
      body.steps = steps.map((step, index) => {
        const clean: Record<string, unknown> = {
          step: index + 1,
          name: step.name?.trim() || undefined,
          approverType: step.approverType,
          approveMode: step.approveMode ?? 'ANY',
        };
        if (step.approverType === 'ROLE') {
          clean.roleId = step.roleId ?? undefined;
          clean.roleCode = step.roleCode?.trim() || undefined;
        } else if (step.approverType === 'ORG_LEADER') {
          clean.orgId = step.orgId ?? undefined;
        } else {
          clean.approverIds = step.approverIds ?? [];
        }
        if (step.timeoutMinutes != null) {
          clean.timeoutMinutes = step.timeoutMinutes;
        }
        if (step.timeoutAction) {
          clean.timeoutAction = step.timeoutAction;
        }
        return clean;
      });
      return body;
    },
    toFormValue: (record) => {
      const conditions = record.matchConditions ?? {};
      return {
        ...record,
        riskLevels: conditions.riskLevels ?? [],
        grantTypes: conditions.grantTypes ?? [],
        subjectTypes: conditions.subjectTypes ?? [],
        roleIds: conditions.roleIds ?? [],
        resourcePatterns: (conditions.resourcePatterns ?? []).join(','),
        minDurationMinutes: conditions.minDurationMinutes,
        maxDurationMinutes: conditions.maxDurationMinutes,
        steps: record.steps ?? [],
      };
    },
    actions: [
      {
        key: 'steps',
        label: '步骤',
        run: (record) => {
          setStepsOf({ id: record.id, name: record.name });
        },
      },
      {
        key: 'enable',
        label: '发布',
        permission: 'approval:write',
        danger: false,
        visible: (record) => writable(record) && record.status !== 'ACTIVE',
        confirm: {
          title: '发布该审批流？',
          description: '此后新发起的实例按该配置流转，在途实例仍使用发起时刻的节点快照。',
        },
        run: async (record) => {
          await changeStatus(record.id, 'ACTIVE');
          toastSuccess('已发布');
        },
      },
      {
        key: 'disable',
        label: '停用',
        permission: 'approval:write',
        visible: (record) => writable(record) && record.status === 'ACTIVE',
        confirm: {
          title: '停用该审批流？',
          description: '停用后不再被新实例命中；在途实例不受影响。',
        },
        run: async (record) => {
          await changeStatus(record.id, 'DISABLED');
          toastSuccess('已停用');
        },
      },
    ],
    detailExtra: (record) => [
      { label: '流程 ID', value: record.id },
      {
        label: '命中条件',
        value: record.matchConditions ? <JsonBlock value={record.matchConditions} maxHeight={160} /> : null,
      },
      {
        label: '自动通过规则',
        value:
          record.autoApproveRules && record.autoApproveRules.length > 0 ? (
            <JsonBlock value={record.autoApproveRules} maxHeight={160} />
          ) : null,
      },
      {
        label: '节点概览',
        value: (
          <div style={{ whiteSpace: 'pre-wrap' }}>
            {(record.steps ?? [])
              .map((step) => `第 ${String(step.step ?? '-')} 级 ${step.name ?? ''}（${
                APPROVER_TYPE_TEXT[step.approverType ?? ''] ?? step.approverType ?? '-'
              } · ${APPROVE_MODE_TEXT[step.approveMode ?? ''] ?? step.approveMode ?? '-'}）`)
              .join('\n')}
          </div>
        ),
      },
    ],
  };

  return (
    <>
      <CrudPage<ApprovalFlow> {...config} />
      <StepsDrawer flow={stepsOf} onClose={() => setStepsOf(null)} />
    </>
  );
}

/** PATCH /{id}/status 的 status 是 @RequestParam 而不是请求体。 */
async function changeStatus(id: number, status: string) {
  await patch<void>(`/api/v1/approval-flows/${id}/status`, undefined, { params: { status } });
}

/**
 * 节点编辑器：受控组件，值就是 ApprovalStep 数组，由外层 Form.Item 注入 value / onChange。
 *
 * 顶部一条 Steps 预览展示整条链的结构与尚无法确定审批人的级，下面的卡片栈负责修改。
 */
function StepsEditor({ value, onChange }: { value?: ApprovalStep[]; onChange?: (value: ApprovalStep[]) => void }) {
  const list = value ?? [];
  const [focused, setFocused] = useState(0);
  const stackRef = useRef<HTMLDivElement>(null);

  const update = (index: number, patchValue: Partial<ApprovalStep>) => {
    onChange?.(list.map((item, position) => (position === index ? { ...item, ...patchValue } : item)));
  };

  const move = (index: number, delta: number) => {
    const target = index + delta;
    if (target < 0 || target >= list.length) {
      return;
    }
    const next = [...list];
    const [item] = next.splice(index, 1);
    next.splice(target, 0, item);
    onChange?.(next);
    setFocused(target);
  };

  // 删掉末尾节点后 focused 会越界，Steps 的 current 与卡片高亮都取夹紧后的下标
  const activeIndex = Math.min(focused, Math.max(list.length - 1, 0));
  const gaps = list.filter((step) => stepGap(step) != null).length;

  const jump = (index: number) => {
    setFocused(index);
    const card = stackRef.current?.querySelector<HTMLElement>(`[data-step-card="${index}"]`);
    // 不使用 behavior:'smooth'：弹窗正文为自带 maxHeight 的滚动容器，平滑滚动在其上不生效
    // （scrollTop 恒为 0）。采用瞬时跳转配合目标卡片描边。
    card?.scrollIntoView({ block: 'center' });
  };

  return (
    <div ref={stackRef}>
      {/*
        节点卡片一张约 230px，六级流程叠起来一千四百像素，全靠滚动条找。这条预览把
        「一共几级、每级派给谁、哪一级还定不出审批人」压成一屏内看得完的一行，点击即直达对应卡片。

        status 逐项显式给：rc-steps 里显式 status 压过 current 推导，所以 current 只用来标
        「刚跳到哪一级」，不会把配置中的节点画成「已通过」。图标也换成序号，不用默认的对勾。
      */}
      <div className="nx-step-preview">
        <div className="nx-step-preview-head">
          <span className="nx-section-title">流转预览</span>
          <span style={{ fontSize: 12, color: gaps > 0 ? 'var(--nx-danger)' : 'var(--nx-muted)' }}>
            共 {list.length} 级{gaps > 0 ? `，其中 ${gaps} 级还定不出审批人` : ''}
          </span>
        </div>
        <Steps
          size="small"
          orientation={list.length > 4 ? 'vertical' : 'horizontal'}
          current={activeIndex}
          onChange={jump}
          items={list.map((step, index) => {
            const gap = stepGap(step);
            return {
              title: step.name?.trim() || `第 ${index + 1} 级`,
              content: gap ?? stepSummary(step),
              status: gap ? ('error' as const) : ('finish' as const),
              icon: gap ? <ExclamationCircleOutlined /> : <span>{index + 1}</span>,
            };
          })}
        />
      </div>

      {list.map((step, index) => (
        <div
          key={index}
          data-step-card={index}
          style={{
            border: `var(--nx-line-width, 1px) solid ${index === activeIndex ? 'var(--nx-primary)' : 'var(--nx-line)'}`,
            padding: 12,
            marginBottom: 10,
          }}
        >
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 8,
              marginBottom: 10,
            }}
          >
            <span className="nx-section-title">第 {index + 1} 级节点</span>
            <Space size={2}>
              <Button
                type="text"
                size="small"
                aria-label={`上移第 ${index + 1} 级节点`}
                title="上移这个节点"
                icon={<ArrowUpOutlined />}
                disabled={index === 0}
                onClick={() => move(index, -1)}
              />
              <Button
                type="text"
                size="small"
                aria-label={`下移第 ${index + 1} 级节点`}
                title="下移这个节点"
                icon={<ArrowDownOutlined />}
                disabled={index === list.length - 1}
                onClick={() => move(index, 1)}
              />
              <Button
                type="text"
                size="small"
                danger
                aria-label={`删除第 ${index + 1} 级节点`}
                title="删除这个节点"
                icon={<DeleteOutlined />}
                disabled={list.length <= 1}
                onClick={() => onChange?.(list.filter((_, position) => position !== index))}
              />
            </Space>
          </div>

          <Row gutter={12}>
            <Col span={8}>
              <StepField label="节点名称">
                <Input
                  allowClear
                  placeholder="如 直属主管审批"
                  value={step.name}
                  onChange={(event) => update(index, { name: event.target.value })}
                />
              </StepField>
            </Col>
            <Col span={8}>
              <StepField label="审批人类型（必填）">
                <Select
                  style={{ width: '100%' }}
                  options={APPROVER_TYPE_OPTIONS}
                  value={step.approverType}
                  onChange={(next: string) => update(index, { approverType: next })}
                />
              </StepField>
            </Col>
            <Col span={8}>
              <StepField label="签署方式">
                <Select
                  style={{ width: '100%' }}
                  options={APPROVE_MODE_OPTIONS}
                  value={step.approveMode ?? 'ANY'}
                  onChange={(next: string) => update(index, { approveMode: next })}
                />
              </StepField>
            </Col>
          </Row>

          <Row gutter={12}>
            <Col span={16}>{approverTarget(index, step, update)}</Col>
            <Col span={8}>
              {step.approverType === 'ROLE' ? (
                <StepField label="角色编码（跨环境导入时优先用编码）">
                  <Input
                    allowClear
                    placeholder="如 TENANT_ADMIN"
                    value={step.roleCode}
                    onChange={(event) => update(index, { roleCode: event.target.value })}
                  />
                </StepField>
              ) : (
                <StepField label="说明">
                  <Hint>{approverHint(step.approverType)}</Hint>
                </StepField>
              )}
            </Col>
          </Row>

          <Row gutter={12}>
            <Col span={8}>
              <StepField label="节点超时（分钟）">
                <InputNumber
                  style={{ width: '100%' }}
                  min={1}
                  max={525600}
                  placeholder="留空则用流程默认值"
                  value={step.timeoutMinutes}
                  onChange={(next) => update(index, { timeoutMinutes: next == null ? undefined : Number(next) })}
                />
              </StepField>
            </Col>
            <Col span={8}>
              <StepField label="节点超时动作">
                <Select
                  allowClear
                  style={{ width: '100%' }}
                  options={TIMEOUT_ACTION_OPTIONS}
                  placeholder="留空则用流程默认值"
                  value={step.timeoutAction}
                  onChange={(next?: string) => update(index, { timeoutAction: next })}
                />
              </StepField>
            </Col>
          </Row>
        </div>
      ))}

      <Button
        icon={<PlusOutlined />}
        onClick={() => onChange?.([...list, { approverType: 'USER', approveMode: 'ANY' }])}
      >
        添加节点
      </Button>
    </div>
  );
}

/**
 * 这一级运行时解析不出审批人的原因，null 表示能解析。
 *
 * <p>判定与 ApprovalFlowService.validateSteps 一致：USER/DELEGATE 只读 approverIds，
 * ROLE 需 roleId 或 roleCode 之一，ORG_LEADER 留空是合法的（沿申请人组织链向上查找）。
 * 三个字段不是依次兜底，因此这里也不能以「任一字段有值」判定通过。</p>
 */
function stepGap(step: ApprovalStep): string | null {
  if (step.approverType === 'USER' || step.approverType === 'DELEGATE') {
    return (step.approverIds ?? []).length === 0 ? '未指定审批人' : null;
  }
  if (step.approverType === 'ROLE') {
    return step.roleId == null && !step.roleCode?.trim() ? '未指定审批角色' : null;
  }
  return null;
}

/** 预览里的第二行。刻意不回显 approverIds / roleId —— 控制台别处也不展示这些自增主键。 */
function stepSummary(step: ApprovalStep): string {
  const type = APPROVER_TYPE_TEXT[step.approverType ?? ''] ?? '未选类型';
  const mode = APPROVE_MODE_TEXT[step.approveMode ?? 'ANY'] ?? '或签';
  const count = (step.approverIds ?? []).length;
  if (step.approverType === 'USER' || step.approverType === 'DELEGATE') {
    return `${type} ${count} 人 · ${mode}`;
  }
  if (step.approverType === 'ROLE') {
    return `${type}${step.roleCode?.trim() ? ` ${step.roleCode.trim()}` : ''} · ${mode}`;
  }
  if (step.approverType === 'ORG_LEADER') {
    return `${step.orgId == null ? '沿申请人组织链' : '指定组织'}的负责人 · ${mode}`;
  }
  return `${type} · ${mode}`;
}

/** 审批人怎么定随 approverType 变化，四种类型对应四种输入。 */
function approverTarget(
  index: number,
  step: ApprovalStep,
  update: (index: number, patchValue: Partial<ApprovalStep>) => void,
): ReactNode {
  if (step.approverType === 'ROLE') {
    return (
      <StepField label="审批角色">
        <RoleSelect
          value={step.roleId}
          onChange={(next) => update(index, { roleId: next })}
          placeholder="该角色的全部生效成员都会收到待办"
        />
        <Hint>平台下发的流程不接受角色 ID，只能填右边的角色编码：运行时是拿工单所属租户去反查角色的。</Hint>
      </StepField>
    );
  }
  if (step.approverType === 'ORG_LEADER') {
    return (
      <StepField label="组织">
        <OrgTreeSelect
          value={step.orgId}
          onChange={(next) => update(index, { orgId: next })}
          placeholder="留空则沿申请人组织链向上找第一个负责人"
        />
        <Hint>平台下发的流程必须留空：运行时会沿申请人自己的组织链向上找负责人，天然按租户自洽。</Hint>
      </StepField>
    );
  }
  // 过去这里是一个 mode="tags" 的自由文本框，让管理员手输用户 ID。而控制台没有任何一处
  // 展示 nxi_user.id：用户列表没有 id 列，详情抽屉只给「用户 UUID」和「外部 ID」。
  // 于是粘进来的数字几乎必然不是主键——UUID 会被 Number() 过滤掉、报另一条错，
  // 数字型的外部 ID 能通过过滤，后端回查不到，报的正是「用户不存在或不属于本租户」，
  // 而这个人明明存在。改成搜人下拉，让填进 approverIds 的只可能是真的主键。
  const label = step.approverType === 'DELEGATE' ? '名义审批人（可多个）' : '审批人（可多个）';
  return (
    <StepField label={label}>
      <PersonMultiSelect
        value={step.approverIds ?? []}
        onChange={(next) => update(index, { approverIds: next })}
      />
    </StepField>
  );
}

function approverHint(approverType?: string): string {
  switch (approverType) {
    case 'ROLE':
      return '按角色的全部生效成员派单，配合签署方式可实现整个管理员组会签。';
    case 'ORG_LEADER':
      return '按主体的组织负责人派单，负责人变动后新发起的实例自动跟随。';
    case 'DELEGATE':
      return '把名义审批人替换为其在委派表中生效的受托人，无生效委派则保留本人。';
    default:
      return '直接指定审批人；同一节点填多个人时由签署方式决定或签还是会签。';
  }
}

function StepField({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div style={{ marginBottom: 10 }}>
      <div style={{ fontSize: 12, color: 'var(--nx-muted)', marginBottom: 4 }}>{label}</div>
      {children}
    </div>
  );
}

/** 步骤视图取自 GET /{id}/steps：服务层已把 step 规范化为从 1 开始连续，比列表里的原始数组可靠。 */
function StepsDrawer({ flow, onClose }: { flow: { id: number; name?: string } | null; onClose: () => void }) {
  const [steps, setSteps] = useState<ApprovalStep[] | null>(null);

  useEffect(() => {
    if (flow == null) {
      return;
    }
    let alive = true;
    setSteps(null);
    get<ApprovalStep[]>(`/api/v1/approval-flows/${flow.id}/steps`)
      .then((list) => {
        if (alive) {
          setSteps(list ?? []);
        }
      })
      .catch(() => {
        if (alive) {
          setSteps([]);
        }
      });
    return () => {
      alive = false;
    };
  }, [flow]);

  const columns: TableColumnsType<ApprovalStep> = [
    { title: '节点', dataIndex: 'step', width: 70, render: (value: unknown) => `第 ${String(value ?? '-')} 级` },
    { title: '名称', dataIndex: 'name', width: 150, render: (value: unknown) => String(value ?? '-') },
    {
      title: '审批人类型',
      dataIndex: 'approverType',
      width: 120,
      render: (value: unknown) => APPROVER_TYPE_TEXT[String(value)] ?? String(value ?? '-'),
    },
    {
      title: '审批目标',
      dataIndex: 'approverIds',
      width: 220,
      render: (_: unknown, record: ApprovalStep) => {
        if (record.approverType === 'ROLE') {
          return record.roleCode ? `${String(record.roleCode)}（#${String(record.roleId ?? '-')}）` : `角色 #${String(record.roleId ?? '-')}`;
        }
        if (record.approverType === 'ORG_LEADER') {
          return record.orgId == null ? '沿申请人组织链向上' : `组织 #${String(record.orgId)}`;
        }
        return <TagList values={(record.approverIds ?? []).map((id) => String(id))} max={4} />;
      },
    },
    {
      title: '签署方式',
      dataIndex: 'approveMode',
      width: 90,
      render: (value: unknown) => APPROVE_MODE_TEXT[String(value)] ?? String(value ?? '-'),
    },
    {
      title: '节点超时',
      dataIndex: 'timeoutMinutes',
      width: 110,
      render: (value: unknown) => (value == null ? <Hint>用流程默认</Hint> : `${String(value)} 分钟`),
    },
    {
      title: '超时动作',
      dataIndex: 'timeoutAction',
      width: 120,
      render: (value: unknown) =>
        value == null ? <Hint>用流程默认</Hint> : (TIMEOUT_ACTION_TEXT[String(value)] ?? String(value)),
    },
  ];

  return (
    <Drawer
      title={flow ? `审批节点 · ${flow.name ?? flow.id}` : '审批节点'}
      size={880}
      open={flow !== null}
      onClose={onClose}
      destroyOnHidden
    >
      <div style={{ marginBottom: 12 }}>
        <Hint>节点按 step 升序流转；任一审批人驳回即整单驳回，不再流转到后续节点。</Hint>
      </div>
      <DataTable<ApprovalStep>
        source={{ records: steps ?? [], loading: steps == null, pagination: false }}
        columns={columns}
      />
    </Drawer>
  );
}
