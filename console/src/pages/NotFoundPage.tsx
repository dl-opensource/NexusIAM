import { Link } from 'react-router-dom';
import { Button, Result } from 'antd';

export default function NotFoundPage() {
  return (
    <Result
      status="404"
      title="404"
      subTitle="页面不存在或已被移除"
      extra={
        <Link to="/dashboard">
          <Button type="primary">返回概览</Button>
        </Link>
      }
    />
  );
}
