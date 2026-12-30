import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { Button, Empty, Input, Tree } from 'antd';
import { ApartmentOutlined, SearchOutlined } from '@ant-design/icons';
import { filterOrgTree, toOrgTreeData, type OrgTreeSelectNode, type OrgVO } from '@/api/org';
import type { OptionSource } from '@/components/optionSource';
import { Hint, SectionPanel } from '@/components/ui';

/** 树体高度：左栏要在表格滚动时保持可见，超出部分在面板内部滚 */
const DEFAULT_HEIGHT = 420;

const DEFAULT_HINT =
  '选中一个组织即按它的整棵子树筛选，并含兼职归属该组织的人；点「全部用户」取消筛选。';

/** 树里所有「有子节点」的 key：命中三级下的一个部门时要把路径整个展开，否则命中项藏在折叠里看不见 */
function expandableKeys(nodes: OrgTreeSelectNode[]): number[] {
  return nodes.flatMap((node) =>
    node.children && node.children.length > 0 ? [node.value, ...expandableKeys(node.children)] : [],
  );
}

export interface OrgTreeFilterProps {
  /** 当前选中的组织；null 表示不按组织筛选 */
  value: number | null;
  onChange: (next: number | null) => void;
  /**
   * 组织树的数据源，由页面取好了传进来。
   *
   * 不在这里自己取：同一页上的「主组织」下拉要的是同一棵树，各取一次就是两个互不知情的副本，
   * 一边刷新另一边还停在旧数据上；而 {@code get} 的并发合并只在同一瞬间有效，指望不上。
   */
  source: OptionSource<OrgVO>;
  title?: ReactNode;
  /** 面板底部的说明，默认讲清「含子组织、含兼职归属」 */
  hint?: ReactNode;
  height?: number;
}

/**
 * 组织树筛选面板：列表页的左栏，点一个组织就把右边的人员按它筛出来。
 *
 * <p>与 {@code OrgTreeSelect} 的分工是「选一个值填进表单」对「圈定一份名单的范围」：
 * 前者是受控输入控件，后者常驻在页面上、改的是查询条件。所以这里用 Tree 而不是 TreeSelect
 * ——下拉需展开才可见，而范围选择器必须持续可见，管理员才能确定当前名单的归属。</p>
 *
 * <p>三种失败状态照 {@code useOptionSource} 的统一口径分开说：没有 {@code org:read} 时明确说明
 * 筛不了（而不是给一棵空树让人以为是本租户没有组织）、接口失败时摊出原因并给重试、
 * 树确实是空的属于第三种情况。把它们混成一句「暂无数据」，管理员就只能去猜。</p>
 */
export function OrgTreeFilter({
  value,
  onChange,
  source,
  title = '组织架构',
  hint = DEFAULT_HINT,
  height = DEFAULT_HEIGHT,
}: OrgTreeFilterProps) {
  const [keyword, setKeyword] = useState('');
  // 左侧导航树不放编码：每行后面拖一长串 feishu_xxx，层级关系反而看不清；
  // 编码属于「选中之后才用得上」的信息，组织架构页右侧详情里有一整行
  const treeData = useMemo(
    () => toOrgTreeData(filterOrgTree(source.items, keyword), { showCode: false }),
    [source.items, keyword],
  );
  /** 搜索命中时需要展开的路径；没有搜索词时为空数组，即默认折叠态。 */
  const searchKeys = useMemo(
    () => (keyword.trim() === '' ? [] : expandableKeys(treeData)),
    [treeData, keyword],
  );
  const [expandedKeys, setExpandedKeys] = useState<number[]>([]);

  /**
   * 数据到位与搜索词变化时把展开状态归位。
   *
   * <p><b>默认折叠</b>：没有搜索词时不自动展开。一棵几百个部门的树在数据到位那一刻
   * 整体展开，左栏需滚动十几屏才能找到目标部门，而左栏的作用是缩小范围，
   * 自身撑满视野与该目的相悖。</p>
   *
   * <p><b>搜索时必须展开</b>：{@link filterOrgTree} 保留的是命中节点连同其祖先，
   * 祖先折叠时命中项不可见。清空搜索词时 {@code searchKeys} 变回空数组、
   * 该 effect 再执行一次，因此回到折叠态。</p>
   *
   * <p>不用 {@code defaultExpandAll}：它只在挂载时求值，而组织树是异步获取的，
   * Tree 在 treeData=[] 时先挂载，数据到达后已无可展开的节点。
   * 展开状态由本组件持有（受控），因此刷新数据不会重置用户刚展开的层级。</p>
   */
  useEffect(() => {
    setExpandedKeys(searchKeys);
  }, [searchKeys]);

  const searchable = !source.denied && source.error === null && source.items.length > 0;

  const body = source.denied ? (
    <Hint>当前账号没有组织查询权限（org:read），无法按组织筛选，列表显示的是全部用户。</Hint>
  ) : source.error ? (
    <Empty
      image={<ApartmentOutlined style={{ fontSize: 28, color: 'var(--nx-faint)' }} />}
      description={`组织树读取失败：${source.error}`}
    >
      <Button size="small" onClick={source.reload}>
        重试
      </Button>
    </Empty>
  ) : source.items.length === 0 ? (
    <Empty
      image={<ApartmentOutlined style={{ fontSize: 28, color: 'var(--nx-faint)' }} />}
      description={source.loading ? '正在加载组织树…' : '本租户还没有组织'}
    />
  ) : treeData.length === 0 ? (
    <Hint>没有名称或编码命中「{keyword}」的组织</Hint>
  ) : (
    <Tree
      blockNode
      height={height}
      treeData={treeData}
      expandedKeys={expandedKeys}
      onExpand={(keys) => setExpandedKeys(keys.map(Number))}
      selectedKeys={value == null ? [] : [value]}
      onSelect={(keys) => onChange(keys.length > 0 ? Number(keys[0]) : null)}
    />
  );

  return (
    <SectionPanel
      title={title}
      extra={
        source.denied ? null : (
          <Button size="small" loading={source.loading} onClick={source.reload}>
            刷新
          </Button>
        )
      }
      bodyStyle={{ padding: 10 }}
    >
      {source.denied ? null : (
        <>
          {/* 搜索框只在真的有一棵树可搜时给：加载失败时留一个输入框，敲进去什么也不会变 */}
          {searchable ? (
            <Input
              allowClear
              prefix={<SearchOutlined style={{ color: 'var(--nx-faint)' }} />}
              placeholder="搜索组织名称或编码"
              value={keyword}
              onChange={(event) => setKeyword(event.target.value)}
              style={{ marginBottom: 6 }}
            />
          ) : null}
          {/* 「全部用户」单独占一行而不是并入树中：它不是一个组织，混入 treeData 需为其构造一个
              不存在的 ID，而后端会用该 ID 查询子树。刷新失败时也保留该项：
              先前选中的组织仍在生效，必须提供清除筛选的入口 */}
          <Button
            type="text"
            size="small"
            block
            style={{ textAlign: 'left', fontWeight: value == null ? 600 : 400 }}
            onClick={() => onChange(null)}
          >
            全部用户
          </Button>
        </>
      )}
      {body}
      {/* 没权限时不说「选中一个组织就会…」：上面已经说清了筛不了，
          下面再挂一段选不了的操作说明，两句自己打自己 */}
      {source.denied ? null : (
        <div style={{ marginTop: 8 }}>
          <Hint style={{ display: 'block' }}>{hint}</Hint>
        </div>
      )}
    </SectionPanel>
  );
}
