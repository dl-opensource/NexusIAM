import type { ReactElement } from 'react';
import { Input, Select } from 'antd';
import { MAX_EXTRA_VALUE_LENGTH, type NormalizedField } from './registerContract';

/**
 * 渲染一个注册字段对应的输入控件。
 *
 * 刻意是「返回元素」的函数而不是组件：Form.Item 通过 cloneElement 把 value / onChange 注入
 * 其直接子元素，包一层自定义组件会使这两个属性无法传递，表单无法接收该值。
 *
 * 门户注册页与控制台「品牌与登录体验 → 登录页配置 → 注册页」的实时预览共用该实现。
 * 预览另行实现一套控件会与实际注册页不一致，而管理员只能看到预览一侧。
 */
export function controlOf(
  field: NormalizedField,
  options?: { size?: 'large' | 'medium'; readOnly?: boolean },
): ReactElement {
  const size = options?.size ?? 'large';
  const readOnly = options?.readOnly === true;
  const placeholder = field.placeholder || field.label;
  switch (field.type) {
    case 'password':
      return (
        <Input.Password
          size={size}
          placeholder={placeholder}
          readOnly={readOnly}
          // 注册页上的口令一律是「新口令」，浏览器不应使用已存的登录口令自动填充
          autoComplete="new-password"
        />
      );
    case 'email':
      return (
        <Input size={size} type="email" placeholder={placeholder} readOnly={readOnly} autoComplete="email" />
      );
    case 'mobile':
      return (
        <Input
          size={size}
          type="tel"
          className="nx-mono"
          placeholder={placeholder}
          readOnly={readOnly}
          autoComplete="tel"
        />
      );
    case 'select':
      /*
       * Select 没有 readOnly 属性，预览中用 open={false} 使其无法展开：
       * 预览需要表达外观而不是可操作性，在预览中实际可选的下拉
       * 会让管理员误认为正在配置候选项。
       */
      return <Select size={size} placeholder={placeholder} options={field.options} open={readOnly ? false : undefined} />;
    case 'date':
      /*
       * 用原生 date 输入而不是 DatePicker：extras 只接受标量字符串，
       * DatePicker 返回的是 Dayjs 对象，序列化为整段 ISO 时间再由后端解析回来没有必要，
       * 注册字段本身即一段日期文本。
       */
      return <Input size={size} type="date" placeholder={placeholder} readOnly={readOnly} />;
    case 'textarea':
      return (
        <Input.TextArea
          size={size}
          rows={3}
          maxLength={MAX_EXTRA_VALUE_LENGTH}
          showCount
          placeholder={placeholder}
          readOnly={readOnly}
        />
      );
    default:
      return <Input size={size} placeholder={placeholder} readOnly={readOnly} autoComplete="off" />;
  }
}
