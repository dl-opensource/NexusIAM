import { Component, type ErrorInfo, type ReactNode } from 'react';
import { Button, Result, Typography } from 'antd';

export interface RouteErrorBoundaryProps {
  /** 变化即清掉错误态：换路由、按刷新都算一次新的尝试 */
  resetKey: string;
  onRetry: () => void;
  onHome: () => void;
  children: ReactNode;
}

interface RouteErrorBoundaryState {
  error: Error | null;
}

/**
 * 页面级错误边界：单个页面渲染失败时只影响该页。
 *
 * <p>缺少该边界时 React 会卸载整棵树，顶栏、侧栏、标签栏一起消失，整个控制台变成空白，
 * 用户既看不到原因也没有可点击的元素，只能自行想到使用浏览器刷新。而失败的往往只是某一个
 * 页面对某一段接口数据的假设（缺少字段、对象返回为分页结构），其余六十个页面完全正常。</p>
 *
 * <p>边界只包裹内容层，不包裹外壳：导航必须保持可用，否则切换到其他页面的恢复路径也不存在。
 * 它也只能捕获渲染与生命周期中的异常；事件回调和请求失败不经过这里，前者由各自的 try/catch
 * 处理，后者由 api/client 的拦截器统一提示。</p>
 */
export class RouteErrorBoundary extends Component<RouteErrorBoundaryProps, RouteErrorBoundaryState> {
  state: RouteErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): RouteErrorBoundaryState {
    return { error };
  }

  componentDidUpdate(previous: RouteErrorBoundaryProps) {
    if (previous.resetKey !== this.props.resetKey && this.state.error !== null) {
      this.setState({ error: null });
    }
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    // 页面上只给一句可读提示，完整组件堆栈留在控制台里 —— 排障要的是后者
    console.error('[console] 页面渲染失败', error, info.componentStack);
  }

  render() {
    const { error } = this.state;
    if (error === null) {
      return this.props.children;
    }
    return (
      <div className="nx-page">
        <Result
          status="error"
          title="页面渲染失败"
          subTitle="其余页面不受影响，可以从左侧导航继续操作。"
          extra={[
            <Button key="retry" type="primary" onClick={this.props.onRetry}>
              重新加载本页
            </Button>,
            <Button key="home" onClick={this.props.onHome}>
              返回概览
            </Button>,
          ]}
        >
          {/* 原文可复制：报障时提供该行比描述「白屏」更有效 */}
          <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 0 }}>
            <Typography.Text code copyable={{ text: error.message }}>
              {error.message}
            </Typography.Text>
          </Typography.Paragraph>
        </Result>
      </div>
    );
  }
}