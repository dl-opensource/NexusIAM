/**
 * 代码高亮。
 *
 * 站点刻意不引入 shiki / prism：文档站的代码块以 shell、yaml、json、sql、java 为主，
 * 语法面窄，一份粘性正则词法器即可覆盖，且不会把整份语法树打进 bundle。
 *
 * 取值规则：按语言取规则表，逐位置依序尝试匹配，命中即整段包裹，未命中的字符原样转义输出。
 * 规则顺序即优先级，注释与字符串必须排在关键字之前。
 */

interface Rule {
  pattern: RegExp;
  cls: string;
}

const esc = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

const kw = (words: string): Rule => ({
  pattern: new RegExp(`\\b(?:${words.split(/\s+/).join('|')})\\b`, 'y'),
  cls: 'tk-kw',
});

const COMMENT_HASH: Rule = { pattern: /#[^\n]*/y, cls: 'tk-com' };
const STRING_DQ: Rule = { pattern: /"(?:\\.|[^"\\\n])*"?/y, cls: 'tk-str' };
const STRING_SQ: Rule = { pattern: /'(?:\\.|[^'\\\n])*'?/y, cls: 'tk-str' };
const NUMBER: Rule = { pattern: /\b\d+(?:\.\d+)?\b/y, cls: 'tk-num' };
const IDENT: Rule = { pattern: /[A-Za-z_$][\w$-]*/y, cls: '' };
const SPACE: Rule = { pattern: /\s+/y, cls: '' };

const BASH: Rule[] = [
  SPACE,
  COMMENT_HASH,
  { pattern: /\$\{?[A-Za-z_][\w]*\}?/y, cls: 'tk-var' },
  STRING_DQ,
  STRING_SQ,
  NUMBER,
  kw('if then else elif fi for in do done while until case esac function return exit break continue local export readonly set unset source eval trap'),
  kw('docker compose git curl mv cp mkdir chmod chown systemctl journalctl kubectl helm pnpm npm java mvn mysql redis-cli openssl grep sed awk jq tail head cat echo printf true false'),
  { pattern: /[|&;<>()]+/y, cls: 'tk-punc' },
  IDENT,
];

const YAML: Rule[] = [
  SPACE,
  COMMENT_HASH,
  { pattern: /^[ \t]*[\w.$-]+(?=[:\s])/my, cls: 'tk-fn' },
  { pattern: /- (?=[\w."'])/y, cls: 'tk-punc' },
  STRING_DQ,
  STRING_SQ,
  { pattern: /\{\{[^}]*\}\}/y, cls: 'tk-var' },
  kw('true false null yes no on off'),
  NUMBER,
  { pattern: /[:>|&*]/y, cls: 'tk-punc' },
  IDENT,
];

const JSON: Rule[] = [
  SPACE,
  { pattern: /"(?:\\.|[^"\\\n])*"(?=\s*:)/y, cls: 'tk-fn' },
  STRING_DQ,
  kw('true false null'),
  NUMBER,
  { pattern: /[{}[\],:]/y, cls: 'tk-punc' },
];

const JAVA: Rule[] = [
  SPACE,
  { pattern: /\/\/[^\n]*/y, cls: 'tk-com' },
  { pattern: /\/\*[\s\S]*?\*\//y, cls: 'tk-com' },
  STRING_DQ,
  { pattern: /@[A-Za-z][\w.]*/y, cls: 'tk-fn' },
  kw('public private protected static final abstract class interface enum record extends implements return if else for while do new try catch finally throw throws import package void boolean int long double byte char this super null true false synchronized volatile transient'),
  { pattern: /\b[A-Z][\w]*\b/y, cls: 'tk-var' },
  NUMBER,
  { pattern: /[{}()[\];,.]/y, cls: 'tk-punc' },
  IDENT,
];

const SQL: Rule[] = [
  SPACE,
  { pattern: /--[^\n]*/y, cls: 'tk-com' },
  { pattern: /\/\*[\s\S]*?\*\//y, cls: 'tk-com' },
  STRING_SQ,
  { pattern: /`[^`\n]*`/y, cls: 'tk-var' },
  kw('CREATE TABLE ALTER ADD COLUMN DROP PRIMARY KEY UNIQUE INDEX CONSTRAINT NOT NULL DEFAULT AUTO_INCREMENT COMMENT ENGINE CHARSET COLLATE IF EXISTS THEN SELECT FROM WHERE INSERT INTO VALUES UPDATE SET DELETE ORDER LIMIT OFFSET AS AND OR IN IS BETWEEN LIKE GROUP BY HAVING JOIN LEFT RIGHT INNER ON USING'),
  kw('VARCHAR INT BIGINT SMALLINT TINYINT TEXT LONGTEXT DATETIME TIMESTAMP DECIMAL BOOLEAN JSON CHAR'),
  NUMBER,
  { pattern: /[(),;.*=]/y, cls: 'tk-punc' },
  IDENT,
];

const TS: Rule[] = [
  SPACE,
  { pattern: /\/\/[^\n]*/y, cls: 'tk-com' },
  { pattern: /\/\*[\s\S]*?\*\//y, cls: 'tk-com' },
  STRING_DQ,
  STRING_SQ,
  { pattern: /`(?:\\.|[^`\\])*`?/y, cls: 'tk-str' },
  kw('import from export default const let var function return if else for while new try catch finally throw async await type interface enum class extends implements as satisfies null undefined true false void never unknown any string number boolean readonly private public static'),
  { pattern: /\b[A-Z][\w]*\b/y, cls: 'tk-var' },
  NUMBER,
  { pattern: /[{}()[\];,.:=?]+/y, cls: 'tk-punc' },
  IDENT,
];

const HTTP: Rule[] = [
  SPACE,
  { pattern: /^GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS/y, cls: 'tk-kw' },
  kw('GET POST PUT PATCH DELETE HEAD OPTIONS HTTP/1.1'),
  { pattern: /[\w-]+(?=: )/y, cls: 'tk-fn' },
  { pattern: /\/[\w./{}-]*/y, cls: 'tk-str' },
  NUMBER,
  IDENT,
];

const XML: Rule[] = [
  SPACE,
  { pattern: /<!--[\s\S]*?-->/y, cls: 'tk-com' },
  { pattern: /<\/?[\w:.-]+/y, cls: 'tk-kw' },
  { pattern: /\/?>/y, cls: 'tk-kw' },
  { pattern: /[\w:.-]+(?==)/y, cls: 'tk-fn' },
  STRING_DQ,
  STRING_SQ,
  IDENT,
];

const PROPERTIES: Rule[] = [
  SPACE,
  COMMENT_HASH,
  { pattern: /^[\w.[\]-]+/my, cls: 'tk-fn' },
  { pattern: /\$\{[^}]*\}/y, cls: 'tk-var' },
  STRING_SQ,
  NUMBER,
  IDENT,
];

const ALIASES: Record<string, Rule[]> = {
  bash: BASH,
  sh: BASH,
  shell: BASH,
  console: BASH,
  dockerfile: BASH,
  yaml: YAML,
  yml: YAML,
  json: JSON,
  jsonc: JSON,
  java: JAVA,
  sql: SQL,
  ts: TS,
  tsx: TS,
  typescript: TS,
  js: TS,
  javascript: TS,
  http: HTTP,
  xml: XML,
  html: XML,
  svg: XML,
  properties: PROPERTIES,
  ini: PROPERTIES,
  env: PROPERTIES,
};

const ESCAPED = /[&<>]/;

/** 高亮一段代码；未知语言只转义不标色。 */
export function highlight(code: string, lang: string): string {
  const rules = ALIASES[lang.toLowerCase()];
  if (!rules) return esc(code);

  let out = '';
  let i = 0;
  while (i < code.length) {
    let matched = false;
    for (const rule of rules) {
      rule.pattern.lastIndex = i;
      const hit = rule.pattern.exec(code);
      if (hit && hit.index === i && hit[0].length > 0) {
        out += rule.cls ? `<span class="${rule.cls}">${esc(hit[0])}</span>` : esc(hit[0]);
        i += hit[0].length;
        matched = true;
        break;
      }
    }
    if (!matched) {
      out += ESCAPED.test(code[i]) ? esc(code[i]) : code[i];
      i += 1;
    }
  }
  return out;
}
