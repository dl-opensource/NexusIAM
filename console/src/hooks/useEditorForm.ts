import { useCallback, useRef } from 'react';
import { Form, type FormInstance } from 'antd';

/**
 * 弹窗表单的 form 实例，以及一个「当前是否可操作 store」的判据。
 *
 * <p>编辑弹窗一律是 {@code destroyOnHidden} 的（口令明文不能留在 DOM 中），因此首屏
 * {@code editing} 为 null 时 {@code <Form>} 未挂载。此时调用 {@code resetFields()} 会触发
 * rc-field-form 的告警：{@code useForm.js:163} 的 {@code warningUnhooked} 延迟一个宏任务检查
 * {@code formHooked}，未连接即报「Instance created by useForm is not connected to any Form element」。
 * 三十多个列表页每次首屏都会产生一条，掩盖真正的错误。</p>
 *
 * <p>{@code formHooked} 由 {@code <Form>} 首次渲染置真，此后不再复位（{@code destroyForm} 只清 store）。
 * 因此只需跳过「第一次打开之前」的几次同步：关闭时的 resetFields 仍须执行，
 * 它负责清除口令明文与上次提交失败留下的校验红字。</p>
 *
 * <p>返回的判据用 useCallback 固定引用，可安全放入 useLayoutEffect 的依赖。
 * 那几个 effect 刻意不把 config/fields 纳入依赖，否则用户正在输入的内容会被 resetFields 清除。</p>
 *
 * <p><b>配套约定：这些弹窗表单都不挂 clearOnDestroy / preserve={false}。</b>
 * 两者都在 {@code <Form>} 或字段卸载时清空 store，而 StrictMode 会把首次挂载执行成
 * mount → unmount → mount。弹窗内容第一次挂载紧跟在回填之后，该次模拟卸载
 * 会把刚写入的整份记录清成空 store，表现为「第一次点击编辑弹出空表单，
 * 关闭后第二次点击才正常」，影响全部三十多个列表页。
 * store 的清空由关闭时的 {@code resetFields()} 负责：这些 Form 都不给 initialValues，
 * resetFields 即把 store 清成 {}，口令/私钥这类明文同样不会留存。</p>
 */
export function useEditorForm<T>(): [FormInstance<T>, (open: boolean) => boolean] {
  const [form] = Form.useForm<T>();
  const opened = useRef(false);
  const shouldSync = useCallback((open: boolean) => {
    if (open) {
      opened.current = true;
      return true;
    }
    return opened.current;
  }, []);
  return [form, shouldSync];
}