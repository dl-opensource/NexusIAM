/**
 * JSON 输入框的表单校验规则。
 *
 * <p>不能只校验「是合法 JSON」：这些字段在后端都有确定的 Java 类型
 * （{@code Map<String, Object>} 或 {@code List<...>}），形状不符时 Jackson 抛
 * {@code HttpMessageNotReadableException}，而 {@code GlobalExceptionHandler:73-79} 把
 * {@code e.getMessage()} 原样写入 {@code R.fail(BAD_REQUEST, …)}，管理员在右上角看到的是
 * 「JSON parse error: Cannot deserialize value of type
 * {@code java.util.LinkedHashMap<java.lang.String,java.lang.Object>} from Array value」，
 * 既不可读，又向浏览器泄露内部类名。因此在提交前按后端的真实类型拦截，
 * 用中文说明应填写的形状。</p>
 */

/** 后端字段的 JSON 形状：{@code Map} 用 object，{@code List} 用 array，两者皆可时用 any。 */
export type JsonShape = 'object' | 'array' | 'any';

const SHAPE_HINT: Record<Exclude<JsonShape, 'any'>, string> = {
  object: '必须是 JSON 对象，形如 {"key":"value"}',
  array: '必须是 JSON 数组，形如 ["a","b"]',
};

/**
 * 生成一条 antd 表单规则。空串合法：项目中 JSON 列的空串一律表示「不传 / 清空」，
 * 是否必填由各自的 {@code required} 规则单独表达。
 */
export function jsonRule(label: string, shape: JsonShape = 'any') {
  return {
    validator: (_: unknown, value: unknown): Promise<void> => {
      if (typeof value !== 'string' || value.trim() === '') {
        return Promise.resolve();
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(value);
      } catch {
        return Promise.reject(new Error(`${label}不是合法的 JSON`));
      }
      if (shape === 'object' && (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed))) {
        return Promise.reject(new Error(`${label}${SHAPE_HINT.object}`));
      }
      if (shape === 'array' && !Array.isArray(parsed)) {
        return Promise.reject(new Error(`${label}${SHAPE_HINT.array}`));
      }
      return Promise.resolve();
    },
  };
}
