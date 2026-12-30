import { Tabs, Tag } from 'antd';
import type { OpenApiDoc, OpenApiErrorGuide, OpenApiOperationDoc } from '@/api/openapi';
import { DataTable } from '@/components/DataTable';
import { Hint, JsonBlock, KeyValue, SectionPanel, ToneTag } from '@/components/ui';

/** 错误表的行：后端 VO 没有 id，用状态码当 key（三组状态互不相同）。 */
type GuideRow = OpenApiErrorGuide & { key: number };

interface Snippet {
  key: string;
  label: string;
  code: string;
}

const STATUS_COLOR: Record<number, string> = { 400: 'gold', 401: 'red', 403: 'orange' };

/**
 * 示例里的根地址。
 *
 * <p>优先用当前控制台的 origin：调用方真正要打的是部署后的域名，文档里写死 localhost 只会让人以为自己配错了。
 * 拿不到 origin（非浏览器环境）时才退回后端按 {@code issuer} 算好的令牌端点。</p>
 */
function baseOf(doc: OpenApiDoc, origin: string): string {
  const trimmed = (origin ?? '').replace(/\/+$/, '');
  if (trimmed) {
    return trimmed;
  }
  return (doc.tokenEndpoint ?? '').replace(/\/oauth2\/token$/, '').replace(/\/+$/, '');
}

/**
 * 生成三种语言的接入片段：换令牌 → 自检 → 调用。
 *
 * <p>刻意写成数组 + join 而不是模板字符串：片段里要出现 {@code ${...}}，而模板字符串会把它当插值。
 * 换成拼接之后，示例代码就是原样输出，不需要在两种转义规则之间来回换算。</p>
 */
function snippetsOf(doc: OpenApiDoc, origin: string, sample?: OpenApiOperationDoc): Snippet[] {
  const base = baseOf(doc, origin);
  const tokenUrl = base + '/oauth2/token';
  const grantsUrl = base + doc.basePath + '/me/grants';
  const samplePath = sample?.path ?? doc.basePath + '/me';
  const method = (sample?.method ?? 'GET').toUpperCase();
  const body = sample?.bodyExample?.trim();
  const withBody = (sample?.body?.length ?? 0) > 0 && !!body && body !== 'null';
  // JSON 里出现单引号时会被 shell 当成字符串结束，用惯用法闭合再打开
  const shellBody = withBody ? body.replace(/'/g, "'\\''") : '';

  const curl: string[] = [
    '# 1) 换访问令牌：client_id / client_secret 来自「应用与单点登录 → 应用」，secret 只在创建时显示一次',
    '#    scope 必须显式传，且取应用登记过的值：不传就拿不到 scope 声明，调用开放 API 会 401',
    "ACCESS_TOKEN=$(curl -s -X POST '" + tokenUrl + "' \\",
    "  -H 'Content-Type: application/x-www-form-urlencoded' \\",
    "  -u '<client_id>:<client_secret>' \\",
    "  -d 'grant_type=client_credentials' \\",
    "  -d 'scope=openid' \\",
    "  | sed -n 's/.*\"access_token\":\"\\([^\"]*\\)\".*/\\1/p')",
    '',
    '# 2) 自检：拿到 403 时先看这份令牌真实获得的权限码，不要依据文档推测',
    "curl -s '" + grantsUrl + "' \\",
    '  -H "Authorization: Bearer $ACCESS_TOKEN"',
    '',
    '# 3) 调用接口：' + method + ' ' + samplePath,
    "curl -s -X " + method + " '" + base + samplePath + "' \\",
    '  -H "Authorization: Bearer $ACCESS_TOKEN"',
  ];
  if (withBody) {
    curl.push("  -H 'Content-Type: application/json' \\");
    curl.push("  -d '" + shellBody + "'");
  }

  const java: string[] = [
    '// JDK 11+ 的 java.net.http，无需第三方 HTTP 库；objectMapper 用项目已有的那个',
    'HttpClient http = HttpClient.newHttpClient();',
    '',
    'String basic = Base64.getEncoder().encodeToString(',
    '        (clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));',
    'HttpRequest tokenRequest = HttpRequest.newBuilder(URI.create("' + tokenUrl + '"))',
    '        .header("Authorization", "Basic " + basic)',
    '        .header("Content-Type", "application/x-www-form-urlencoded")',
    '        .POST(HttpRequest.BodyPublishers.ofString("grant_type=client_credentials&scope=openid"))',
    '        .build();',
    'String tokenJson = http.send(tokenRequest, HttpResponse.BodyHandlers.ofString()).body();',
    'String accessToken = objectMapper.readTree(tokenJson).path("access_token").asText();',
    '',
    'HttpRequest apiRequest = HttpRequest.newBuilder(URI.create("' + base + samplePath + '"))',
    '        .header("Authorization", "Bearer " + accessToken)',
  ];
  if (withBody) {
    java.push('        .header("Content-Type", "application/json")');
    java.push('        // bodyJson：请求体 JSON，用 Jackson 从 DTO 序列化即可');
    java.push('        .method("' + method + '", HttpRequest.BodyPublishers.ofString(bodyJson))');
  } else {
    java.push('        .GET()');
  }
  java.push('        .build();');
  java.push('System.out.println(http.send(apiRequest, HttpResponse.BodyHandlers.ofString()).body());');

  const node: string[] = [
    '// Node 18+ 自带 fetch，无需依赖',
    'const basic = Buffer.from(`${clientId}:${clientSecret}`).toString("base64");',
    'const tokenRes = await fetch("' + tokenUrl + '", {',
    '  method: "POST",',
    '  headers: {',
    '    Authorization: "Basic " + basic,',
    '    "Content-Type": "application/x-www-form-urlencoded",',
    '  },',
    '  body: new URLSearchParams({ grant_type: "client_credentials", scope: "openid" }),',
    '});',
    'const { access_token: accessToken } = await tokenRes.json();',
    '',
    'const apiRes = await fetch("' + base + samplePath + '", {',
    '  method: "' + method + '",',
    '  headers: {',
    '    Authorization: `Bearer ${accessToken}`,',
  ];
  if (withBody) {
    node.push('    "Content-Type": "application/json",');
  }
  node.push('  },');
  if (withBody) {
    node.push('  body: JSON.stringify(' + body + '),');
  }
  node.push('});');
  node.push('console.log(await apiRes.json());');

  return [
    { key: 'curl', label: 'curl', code: curl.join('\n') },
    { key: 'java', label: 'Java', code: java.join('\n') },
    { key: 'node', label: 'Node.js', code: node.join('\n') },
  ];
}

/**
 * 应用对接指引。
 *
 * <p>纯文字步骤不足以让调用方敲出一次请求，所以这里给可复制的片段、真实端点与真实错误语义 ——
 * 三者都来自后端，页面只负责排版，不自己编一份调用说明。</p>
 */
export default function OpenApiGuidePanel({
  doc,
  origin,
  sample,
  operationCount,
}: {
  doc: OpenApiDoc;
  origin: string;
  /** 用来生成调用示例的接口；取目录第一条，缺省退化成自检接口 */
  sample?: OpenApiOperationDoc;
  operationCount: number;
}) {
  const snippets = snippetsOf(doc, origin, sample);
  const guides: GuideRow[] = (doc.errorGuides ?? []).map((guide) => ({ ...guide, key: guide.status }));
  const tenantHeader = doc.tenantHeader ?? 'X-Tenant-Code';

  return (
    <SectionPanel
      title="应用对接指引"
      description="三步打通：建应用拿凭据 → 换 access_token → 带 Bearer 调用；下面的片段可直接复制执行"
      extra={<Tag style={{ marginInlineEnd: 0 }}>{doc.version}</Tag>}
    >
      <ol style={{ margin: 0, paddingLeft: 18, fontSize: 13, lineHeight: 1.9 }}>
        {doc.authSteps.map((step, index) => (
          <li key={index}>{step}</li>
        ))}
      </ol>

      <div style={{ marginTop: 18 }}>
        <KeyValue
          columns={3}
          items={[
            { label: '接口前缀', value: <span className="nx-mono">{doc.basePath}</span> },
            { label: '令牌端点', value: <span className="nx-mono">{doc.tokenEndpoint ?? '-'}</span> },
            { label: '租户自检请求头', value: <span className="nx-mono">{tenantHeader}</span> },
            { label: '出厂接口', value: `${operationCount} 个` },
            { label: '接受的令牌', value: '仅接受 scope 声明非空的 access_token（id_token 会 401）' },
            { label: '隔离边界', value: '应用所属租户；X-Tenant-Id 之类一律不读' },
            {
              label: '跨租户例外',
              value: '「目录同步」分组：tenantCode 显式声明、不分页返回全量；平台租户应用，或由平台管理员按数据集授予 directory:<数据集>:read',
            },
          ]}
        />
      </div>

      <div style={{ marginTop: 18 }}>
        <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 6 }}>可直接复制的接入片段</div>
        <Tabs
          size="small"
          items={snippets.map((snippet) => ({
            key: snippet.key,
            label: snippet.label,
            children: <JsonBlock value={snippet.code} maxHeight={380} />,
          }))}
        />
        <Hint>片段中的域名取自当前控制台地址；更换为正式域名时只替换前缀，路径、请求头与参数无需修改。</Hint>
        <Hint style={{ display: 'block', marginTop: 6 }}>
          换取令牌时必须显式传 <span className="nx-mono">scope</span>：client_credentials 只把本次请求的取值写入令牌，
          不会继承应用登记的 scope，一个都不传即换到一张<b>没有 scope 声明</b>的令牌，
          调用开放 API 会得到 401（code 2013「该令牌不是访问令牌」）。
          <span className="nx-mono">openid</span> 是默认登记值；应用在协议配置中自定义过 scope 时，
          须改为自身登记过的值。填写未登记的值时令牌端点直接返回{' '}
          <span className="nx-mono">invalid_scope</span>。
        </Hint>
      </div>

      <div style={{ marginTop: 18 }}>
        <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 6 }}>失败时按以下顺序排查</div>
        <DataTable<GuideRow>
          rowKey="key"
          size="small"
          source={{ records: guides, loading: false, pagination: false }}
          columns={[
            {
              title: 'HTTP 状态',
              dataIndex: 'status',
              width: 100,
              render: (value: unknown) => (
                <ToneTag tone={STATUS_COLOR[Number(value)] ?? 'default'}>
                  {String(value)}
                </ToneTag>
              ),
            },
            {
              title: '响应体 code',
              dataIndex: 'codes',
              width: 170,
              render: (value: unknown) =>
                Array.isArray(value) && value.length > 0 ? (
                  <span className="nx-mono" style={{ fontSize: 12 }}>
                    {value.join(' / ')}
                  </span>
                ) : (
                  <span className="nx-faint">-</span>
                ),
            },
            { title: '什么情况下会返回', dataIndex: 'meaning' },
            { title: '调用方该做什么', dataIndex: 'action' },
          ]}
          locale={{ emptyText: <div className="nx-empty">后端未下发错误指引</div> }}
        />
      </div>

      <div style={{ marginTop: 12 }}>
        <Hint>
          三个常见误解：① 令牌代表<b>应用</b>而不是某个用户，控制台会话能做的事它不一定能做；
          ② 调用方<b>除「目录同步」外不能</b>声明租户，{tenantHeader} 只做一致性校验，填错直接 403；
          ③ 业务失败是 HTTP 200 + 非 0 code，只有认证与授权失败才给出 401/403。
          「目录同步」是唯一的跨租户例外：它靠 <span className="nx-mono">tenantCode</span> 参数声明要读哪个租户，
          不分页一次返回全量。准入两条路选一：应用属于平台租户（tenant_id=0），或由平台管理员为该应用
          逐个勾上 <span className="nx-mono">directory:&lt;数据集&gt;:read</span>（只同步用户就只勾用户，
          不必连带拿到权限树）；通配 <span className="nx-mono">*</span> 不包含它们。
        </Hint>
      </div>
    </SectionPanel>
  );
}
