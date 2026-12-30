import { useEffect } from 'react';
import { App as AntdApp } from 'antd';
import type { MessageInstance } from 'antd/es/message/interface';

let bound: MessageInstance | null = null;

export function toastError(content: string) {
  bound?.error(content);
}

export function toastSuccess(content: string) {
  bound?.success(content);
}

/**
 * 把 antd App 提供的 message 实例接到模块级函数上。
 *
 * axios 拦截器在 React 树之外，只能调模块级函数；而直接调 antd 的静态 message.error
 * 既拿不到 ConfigProvider 的主题，也会在控制台打印 "Static function can not consume
 * context" 警告。挂一个桥接组件后，拦截器与页面用的是同一个 message 实例。
 */
export function FeedbackBridge() {
  const { message } = AntdApp.useApp();
  useEffect(() => {
    bound = message;
    return () => {
      bound = null;
    };
  }, [message]);
  return null;
}
