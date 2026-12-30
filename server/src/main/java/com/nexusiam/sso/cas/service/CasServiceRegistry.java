package com.nexusiam.sso.cas.service;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.audit.AuditCategory;
import com.nexusiam.audit.AuditEvent;
import com.nexusiam.audit.AuditResult;
import com.nexusiam.audit.AuditSeverity;
import com.nexusiam.audit.AuditService;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.common.tenant.TenantContext;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.meta.IamFieldCatalog;
import com.nexusiam.sso.cas.dto.CasServiceQuery;
import com.nexusiam.sso.cas.dto.CasServiceSaveRequest;
import com.nexusiam.sso.cas.entity.CasServiceRecord;
import com.nexusiam.sso.cas.mapper.CasServiceMapper;
import com.nexusiam.sso.cas.support.CasProtocolVersion;
import com.nexusiam.sso.cas.vo.CasServiceUrlCheckVO;
import com.nexusiam.sso.cas.vo.CasServiceVO;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * CAS 服务注册表：管理侧 CRUD 与协议侧的 service URL 白名单匹配。
 *
 * <p>租户隔离：MyBatis-Plus 租户拦截器已关闭，本类每条查询都显式带 tenant_id。</p>
 *
 * <p>正则安全：{@code service_url_pattern} 是运行时 SSO 链路的关键配置，错误的正则
 * 只在运行期 SSO 链路上暴露，因此保存时必须 {@link Pattern#compile} 通过，
 * 长度受限，并用「charAt 调用预算」探针实际执行一次——这是在不依赖线程中断
 * （Java 正则引擎不响应 interrupt）的前提下阻断灾难性回溯的唯一方式。</p>
 *
 * <p>属性释放：白名单里的源属性名在保存时按字段目录（usage {@code casAttribute}）校验，
 * 因为运行时取不到值只静默跳过，不报错也不记日志，事后无法定位。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CasServiceRegistry {

    public static final String STATUS_ACTIVE = "ACTIVE";
    public static final String STATUS_DISABLED = "DISABLED";

    /** allowed_proxies 中以该前缀开头的条目按正则解释，其余按 URL 前缀解释 */
    public static final String PROXY_REGEX_PREFIX = "regex:";

    private static final Set<String> STATUSES = Set.of(STATUS_ACTIVE, STATUS_DISABLED);
    private static final int PATTERN_MAX_LENGTH = 512;
    /** 保存时探针的 charAt 预算：正常正则在 200 字符输入上只需几千次 */
    private static final long SAVE_PROBE_BUDGET = 3_000_000L;
    /** 运行时匹配的 charAt 预算：请求线程不能被一条坏正则挂住 */
    private static final long RUNTIME_BUDGET = 1_000_000L;
    private static final int SERVICE_URL_MAX_LENGTH = 2048;

    private final CasServiceMapper casServiceMapper;
    private final AuditService auditService;
    /**
     * 属性释放的源名要按字段目录校验，而目录里的 casAttribute 词表只覆盖基础属性与扩展字段；
     * 协议桥接改名产出的目标名同样是合法源名，所以还要问 {@link ProtocolBridgeService} 一句。
     * {@code CasProtocolService} 同时依赖本类与桥接服务，但桥接服务不反向依赖它们，不会成环。
     */
    private final IamFieldCatalog fieldCatalog;
    private final ProtocolBridgeService bridgeService;

    /** 匹配结果。record 为 null 表示未命中，reason 说明原因。 */
    public record Match(CasServiceRecord record, String pattern, int candidateCount, String reason) {

        public boolean matched() {
            return record != null;
        }
    }

    // ============================== 查询 ==============================

    public PageResult<CasServiceVO> page(CasServiceQuery query) {
        CasServiceQuery condition = query == null ? new CasServiceQuery() : query;
        long tenantId = resolveTenantScope(condition.getTenantId());
        String keyword = condition.getKeyword();
        LambdaQueryWrapper<CasServiceRecord> wrapper = new LambdaQueryWrapper<CasServiceRecord>()
                .eq(CasServiceRecord::getTenantId, tenantId)
                .eq(hasText(condition.getProtocolVersion()),
                        CasServiceRecord::getProtocolVersion, trimOrNull(condition.getProtocolVersion()))
                .eq(hasText(condition.getStatus()),
                        CasServiceRecord::getStatus, upper(condition.getStatus()))
                .and(keyword != null, w -> w.like(CasServiceRecord::getName, keyword)
                        .or().like(CasServiceRecord::getServiceUrlPattern, keyword)
                        .or().like(CasServiceRecord::getLogoutUrl, keyword))
                .orderByDesc(CasServiceRecord::getId);
        IPage<CasServiceRecord> page = casServiceMapper.selectPage(
                Page.of(condition.getPageNum(), condition.getPageSize()), wrapper);
        return PageResult.of(page.getRecords().stream().map(CasServiceVO::from).toList(),
                page.getTotal(), page.getCurrent(), page.getSize());
    }

    public CasServiceVO detail(Long id) {
        return CasServiceVO.from(require(id));
    }

    public CasServiceRecord require(Long id) {
        CasServiceRecord record = id == null ? null : casServiceMapper.selectById(id);
        if (record == null) {
            throw new BizException(ErrorCode.CAS_SERVICE_NOT_ALLOWED, "CAS 服务配置不存在: " + id);
        }
        SecurityUtils.requireSameTenant(record.getTenantId());
        return record;
    }

    public CasServiceRecord findById(long tenantId, Long id) {
        if (id == null) {
            return null;
        }
        return casServiceMapper.selectOne(new LambdaQueryWrapper<CasServiceRecord>()
                .eq(CasServiceRecord::getTenantId, tenantId)
                .eq(CasServiceRecord::getId, id)
                .last("LIMIT 1"));
    }

    /**
     * 协议端点入口：在指定租户内找到第一条 status=ACTIVE 且正则命中该 service URL 的记录。
     * 找不到时绝不返回可用记录——调用方必须渲染错误页，不得重定向到未匹配的 URL。
     */
    public Match match(long tenantId, String serviceUrl) {
        String normalized = trimOrNull(serviceUrl);
        if (normalized == null) {
            return new Match(null, null, 0, "缺少 service 参数");
        }
        if (normalized.length() > SERVICE_URL_MAX_LENGTH) {
            return new Match(null, null, 0, "service 参数超过 " + SERVICE_URL_MAX_LENGTH + " 字符");
        }
        String schemeError = requireHttpScheme(normalized);
        if (schemeError != null) {
            return new Match(null, null, 0, schemeError);
        }
        List<CasServiceRecord> candidates = casServiceMapper.selectList(
                new LambdaQueryWrapper<CasServiceRecord>()
                        .eq(CasServiceRecord::getTenantId, tenantId)
                        .eq(CasServiceRecord::getStatus, STATUS_ACTIVE)
                        .orderByAsc(CasServiceRecord::getId));
        if (candidates.isEmpty()) {
            return new Match(null, null, 0, "当前租户没有启用中的 CAS 服务配置");
        }
        List<String> exhausted = new ArrayList<>();
        for (CasServiceRecord candidate : candidates) {
            String regex = candidate.getServiceUrlPattern();
            if (!hasText(regex)) {
                continue;
            }
            Pattern pattern;
            try {
                pattern = Pattern.compile(regex);
            } catch (PatternSyntaxException e) {
                // 保存时已校验；若历史数据里有坏正则，跳过它而不是让整条链路 500
                log.warn("CAS 服务正则编译失败，已跳过: id={}, err={}", candidate.getId(), e.getMessage());
                continue;
            }
            try {
                if (matchesWithBudget(pattern, normalized, RUNTIME_BUDGET)) {
                    return new Match(candidate, regex, candidates.size(), null);
                }
            } catch (ReDoSBudgetExceededException e) {
                // 历史数据里的坏正则不能挂住请求线程，跳过并告警
                log.warn("CAS 服务正则回溯超预算，已跳过: id={}, pattern={}", candidate.getId(), regex);
                continue;
            }
            exhausted.add(regex);
        }
        return new Match(null, null, candidates.size(),
                "service 未命中任何启用中的匹配规则，已尝试 " + exhausted.size() + " 条");
    }

    /** 管理侧试匹配：拿真实 service URL 验证指定记录的正则。 */
    public CasServiceUrlCheckVO validateUrl(Long id, String serviceUrl) {
        CasServiceRecord record = require(id);
        String url = trimOrNull(serviceUrl);
        CasServiceUrlCheckVO.CasServiceUrlCheckVOBuilder builder = CasServiceUrlCheckVO.builder()
                .serviceUrl(url)
                .serviceId(record.getId())
                .serviceName(record.getName())
                .matchedPattern(record.getServiceUrlPattern())
                .protocolVersion(record.getProtocolVersion());
        if (url == null) {
            return builder.matched(false).candidateCount(0).reason("service 参数不能为空").build();
        }
        if (url.length() > SERVICE_URL_MAX_LENGTH) {
            return builder.matched(false).candidateCount(0)
                    .reason("service 长度超过 " + SERVICE_URL_MAX_LENGTH + " 字符").build();
        }
        String schemeError = requireHttpScheme(url);
        if (schemeError != null) {
            return builder.matched(false).candidateCount(0).reason(schemeError).build();
        }
        Pattern pattern;
        try {
            pattern = Pattern.compile(record.getServiceUrlPattern());
        } catch (PatternSyntaxException e) {
            return builder.matched(false).candidateCount(0)
                    .reason("该记录的正则无法编译：" + describe(e)).build();
        }
        long others = casServiceMapper.selectCount(new LambdaQueryWrapper<CasServiceRecord>()
                .eq(CasServiceRecord::getTenantId, record.getTenantId())
                .eq(CasServiceRecord::getStatus, STATUS_ACTIVE));
        try {
            boolean hit = matchesWithBudget(pattern, url, SAVE_PROBE_BUDGET);
            if (hit) {
                String note = STATUS_ACTIVE.equals(record.getStatus())
                        ? "命中，且该记录处于启用状态，协议端点会放行"
                        : "命中，但该记录状态为 " + record.getStatus() + "，协议端点仍会拒绝";
                return builder.matched(true).candidateCount((int) others).reason(note).build();
            }
            return builder.matched(false).candidateCount((int) others)
                    .reason("未命中。注意 Pattern.matches 是全匹配语义：正则必须覆盖整个 URL，"
                            + "常见写法是 https://app\\.example\\.com/.* 而不是 /callback")
                    .build();
        } catch (ReDoSBudgetExceededException e) {
            return builder.matched(false).candidateCount((int) others)
                    .reason("匹配超出回溯预算，该正则存在灾难性回溯风险，请改写后重试").build();
        }
    }

    // ============================== 变更 ==============================

    @Transactional(rollbackFor = Exception.class)
    public CasServiceVO create(CasServiceSaveRequest request) {
        long tenantId = TenantContext.tenantId();
        String name = request.getName().trim();
        if (findByName(tenantId, name) != null) {
            throw new BizException(ErrorCode.CONFLICT, "CAS 服务名称已存在: " + name);
        }
        String regex = validatePattern(request.getServiceUrlPattern());
        CasServiceRecord entity = new CasServiceRecord();
        entity.setTenantId(tenantId);
        entity.setName(name);
        entity.setServiceUrlPattern(regex);
        entity.setProtocolVersion(normalizeVersion(request.getProtocolVersion(), CasProtocolVersion.V3_0.code()));
        entity.setStatus(normalizeStatus(request.getStatus(), STATUS_ACTIVE));
        entity.setLogoutUrl(validateLogoutUrl(request.getLogoutUrl()));
        entity.setAttributeRelease(serializeAttributeRelease(request.getAttributeRelease(), tenantId));
        entity.setAllowedProxies(serializeAllowedProxies(request.getAllowedProxies()));
        entity.setSignAssertion(rejectUnsupportedSigning(request.getSignAssertion()));
        entity.setDeleted(0);
        casServiceMapper.insert(entity);
        CasServiceRecord saved = casServiceMapper.selectById(entity.getId());
        audit(saved, "cas.service_created", "create", AuditResult.SUCCESS, null, null);
        return CasServiceVO.from(saved);
    }

    @Transactional(rollbackFor = Exception.class)
    public CasServiceVO update(Long id, CasServiceSaveRequest request) {
        CasServiceRecord existing = require(id);
        long tenantId = existing.getTenantId();
        String name = request.getName().trim();
        CasServiceRecord sameName = findByName(tenantId, name);
        if (sameName != null && !sameName.getId().equals(existing.getId())) {
            throw new BizException(ErrorCode.CONFLICT, "CAS 服务名称已存在: " + name);
        }
        String regex = validatePattern(request.getServiceUrlPattern());
        CasServiceVO before = CasServiceVO.from(existing);

        existing.setName(name);
        existing.setServiceUrlPattern(regex);
        existing.setProtocolVersion(normalizeVersion(request.getProtocolVersion(), existing.getProtocolVersion()));
        existing.setStatus(normalizeStatus(request.getStatus(), existing.getStatus()));
        existing.setLogoutUrl(validateLogoutUrl(request.getLogoutUrl()));
        existing.setAttributeRelease(serializeAttributeRelease(request.getAttributeRelease(), tenantId));
        existing.setAllowedProxies(serializeAllowedProxies(request.getAllowedProxies()));
        existing.setSignAssertion(rejectUnsupportedSigning(request.getSignAssertion()));
        casServiceMapper.updateById(existing);
        CasServiceRecord saved = casServiceMapper.selectById(id);
        audit(saved, "cas.service_updated", "update", AuditResult.SUCCESS, before, CasServiceVO.from(saved));
        return CasServiceVO.from(saved);
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(Long id) {
        CasServiceRecord existing = require(id);
        CasServiceVO before = CasServiceVO.from(existing);
        casServiceMapper.deleteById(id);
        audit(existing, "cas.service_deleted", "delete", AuditResult.SUCCESS, before, null);
    }

    public CasServiceRecord findByName(long tenantId, String name) {
        if (!hasText(name)) {
            return null;
        }
        return casServiceMapper.selectOne(new LambdaQueryWrapper<CasServiceRecord>()
                .eq(CasServiceRecord::getTenantId, tenantId)
                .eq(CasServiceRecord::getName, name.trim())
                .orderByDesc(CasServiceRecord::getId)
                .last("LIMIT 1"));
    }

    // ============================== 配置解析 ==============================

    /**
     * 属性释放白名单，默认拒绝：JSON 为空 -> 空 Map -> 不释放任何属性。
     * 支持两种写法：字符串数组（同名释放）与对象（CAS 属性名 -> 源属性名）。
     */
    public Map<String, String> attributeWhitelist(CasServiceRecord record) {
        Map<String, String> result = new LinkedHashMap<>();
        if (record == null) {
            return result;
        }
        String json = record.getAttributeRelease();
        if (!hasText(json)) {
            return result;
        }
        String trimmed = json.trim();
        if (trimmed.startsWith("[")) {
            for (String name : JsonUtils.toStringList(trimmed)) {
                if (hasText(name)) {
                    result.put(name.trim(), name.trim());
                }
            }
            return result;
        }
        Map<String, Object> raw = JsonUtils.toMap(trimmed);
        for (Map.Entry<String, Object> entry : raw.entrySet()) {
            if (!hasText(entry.getKey())) {
                continue;
            }
            Object value = entry.getValue();
            String source = value == null ? entry.getKey() : String.valueOf(value).trim();
            result.put(entry.getKey().trim(), source.isEmpty() ? entry.getKey().trim() : source);
        }
        return result;
    }

    public List<String> allowedProxies(CasServiceRecord record) {
        if (record == null || !hasText(record.getAllowedProxies())) {
            return List.of();
        }
        return JsonUtils.toStringList(record.getAllowedProxies());
    }

    public CasProtocolVersion protocolVersion(CasServiceRecord record) {
        return CasProtocolVersion.parse(record == null ? null : record.getProtocolVersion());
    }

    /**
     * 该服务记录是否仍然要求对校验响应签名。
     *
     * <p>历史数据里可能残留 {@code sign_assertion=1}。CAS 1.0/2.0/3.0 协议没有为校验响应定义签名机制，
     * 这个标记不会产生任何签名，因此协议侧读到它时必须显式留痕，
     * 否则「配了却没生效」又变成一次静默失效。</p>
     */
    public boolean signAssertionRequested(CasServiceRecord record) {
        return record != null && record.getSignAssertion() != null && record.getSignAssertion() == 1;
    }

    // ============================== 校验工具 ==============================

    /** 编译 + 长度 + 灾难性回溯探针三重校验，返回规范化后的正则。 */
    public String validatePattern(String rawPattern) {
        String regex = trimOrNull(rawPattern);
        if (regex == null) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "service 匹配正则不能为空");
        }
        if (regex.length() > PATTERN_MAX_LENGTH) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "service 匹配正则长度不能超过 " + PATTERN_MAX_LENGTH + " 字符，当前 " + regex.length());
        }
        Pattern pattern;
        try {
            pattern = Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "正则无法编译：" + describe(e));
        }
        String nesting = detectCatastrophicNesting(regex);
        if (nesting != null) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "正则存在嵌套量词（" + nesting + "），会造成灾难性回溯（ReDoS），请改写");
        }
        for (String probe : probeInputs()) {
            try {
                matchesWithBudget(pattern, probe, SAVE_PROBE_BUDGET);
            } catch (ReDoSBudgetExceededException e) {
                throw new BizException(ErrorCode.VALIDATION_FAILED,
                        "正则在探针输入 \"" + abbreviate(probe) + "\" 上回溯次数超出预算，"
                                + "存在 ReDoS 风险，请避免嵌套量词与重叠分支");
            }
        }
        return regex;
    }

    private static String describe(PatternSyntaxException e) {
        String message = e.getDescription() == null ? e.getMessage() : e.getDescription();
        int index = e.getIndex();
        return index >= 0 ? message + "（位置 " + index + "）" : message;
    }

    /** 探针输入：长重复串 + 失配结尾，是触发指数级回溯的典型形态。 */
    private static List<String> probeInputs() {
        return List.of(
                "https://" + "a".repeat(48) + "!" ,
                "https://" + "abc/".repeat(24) + "\u0000",
                "http://" + "x".repeat(64) + "/?".repeat(8));
    }

    /**
     * 检测确定性的指数级回溯写法：被量词化的分组，其每个顶层分支都是
     * 「单个原子 + 重复量词」，例如 {@code (a+)+}、{@code (.*)*}、{@code ([a-z]+|\d+)*}。
     * 像 {@code (?:[^/]+/)+} 这种分支里带字面分隔符的写法不会被误判——
     * 分隔符消解了重复的歧义，不会产生灾难性回溯；真正危险的形态最终仍由探针预算兜底。
     */
    static String detectCatastrophicNesting(String regex) {
        int depth = 0;
        int[] groupStart = new int[64];
        for (int i = 0; i < regex.length(); i++) {
            char c = regex.charAt(i);
            if (c == '\\') {
                i++;
                continue;
            }
            if (c == '[') {
                i = skipCharClass(regex, i);
                continue;
            }
            if (c == '(') {
                if (depth < groupStart.length) {
                    groupStart[depth] = i;
                }
                depth++;
                continue;
            }
            if (c == ')') {
                depth--;
                if (depth < 0) {
                    depth = 0;
                    continue;
                }
                int next = i + 1;
                if (next >= regex.length() || !isRepeatQuantifier(regex, next)) {
                    continue;
                }
                int open = depth < groupStart.length ? groupStart[depth] : 0;
                String group = regex.substring(open, i + 1);
                String body = stripGroupWrapper(group);
                if (isPureRepeatBody(body)) {
                    return group + quantifierAt(regex, next);
                }
                continue;
            }
        }
        return null;
    }

    /** 跳过字符类，返回 ']' 所在下标。 */
    private static int skipCharClass(String regex, int openIndex) {
        int i = openIndex;
        while (i + 1 < regex.length()) {
            char c = regex.charAt(i + 1);
            if (c == '\\') {
                i += 2;
                continue;
            }
            if (c == ']') {
                return i + 1;
            }
            i++;
        }
        return regex.length() - 1;
    }

    private static boolean isRepeatQuantifier(String regex, int index) {
        char c = regex.charAt(index);
        if (c == '*' || c == '+') {
            return true;
        }
        if (c != '{') {
            return false;
        }
        int end = regex.indexOf('}', index);
        if (end < 0) {
            return false;
        }
        String bounds = regex.substring(index + 1, end);
        // {n,} 与 {n,m} 是重复量词；{n} 只重复固定次数，不构成灾难性回溯
        return bounds.matches("\\d+,") || bounds.matches("\\d+,\\d+");
    }

    private static String quantifierAt(String regex, int index) {
        char c = regex.charAt(index);
        if (c != '{') {
            return String.valueOf(c);
        }
        int end = regex.indexOf('}', index);
        return end < 0 ? "{" : regex.substring(index, end + 1);
    }

    /** 去掉外层括号与 {@code ?:}/{@code <?=} 等分组修饰。 */
    private static String stripGroupWrapper(String group) {
        String body = group.substring(1, group.length() - 1);
        if (body.startsWith("?")) {
            if (body.startsWith("?:")) {
                return body.substring(2);
            }
            int colon = body.indexOf(':');
            if (colon > 0) {
                return body.substring(colon + 1);
            }
        }
        return body;
    }

    private static boolean isPureRepeatBody(String body) {
        if (body == null || body.isEmpty()) {
            return false;
        }
        List<String> alternatives = splitTopLevelAlternation(body);
        for (String alternative : alternatives) {
            if (!isQuantifiedAtom(alternative)) {
                return false;
            }
        }
        return true;
    }

    /** 按不在括号/字符类内部的 '|' 切分顶层分支。 */
    private static List<String> splitTopLevelAlternation(String body) {
        List<String> parts = new ArrayList<>();
        int depth = 0;
        int start = 0;
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (c == '\\') {
                i++;
                continue;
            }
            if (c == '[') {
                i = skipCharClass(body, i);
                continue;
            }
            if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
            } else if (c == '|' && depth == 0) {
                parts.add(body.substring(start, i));
                start = i + 1;
            }
        }
        parts.add(body.substring(start));
        return parts;
    }

    /** 分支必须是「单个原子 + 重复量词」，如 a+、.*、[a-z]+、\d{2,}。 */
    private static boolean isQuantifiedAtom(String alternative) {
        if (alternative == null || alternative.isEmpty()) {
            return false;
        }
        int atomEnd = atomLength(alternative);
        if (atomEnd <= 0 || atomEnd >= alternative.length()) {
            return false;
        }
        return isRepeatQuantifier(alternative, atomEnd)
                && atomEnd + quantifierAt(alternative, atomEnd).length() == alternative.length();
    }

    /** 返回首个原子的长度：转义符 2、字符类到 ']'、普通字符 1。 */
    private static int atomLength(String fragment) {
        char first = fragment.charAt(0);
        if (first == '\\') {
            return fragment.length() > 1 ? 2 : -1;
        }
        if (first == '[') {
            int close = skipCharClass(fragment, 0);
            return close + 1 > fragment.length() ? -1 : close + 1;
        }
        if (first == '(' || first == ')' || first == '|' || first == '*' || first == '+' || first == '?') {
            return -1;
        }
        return 1;
    }

    /**
     * 带回溯预算的全匹配。Java 正则引擎不响应线程中断，唯一可靠的掐断手段是
     * 统计引擎对输入的 charAt 调用次数：正常正则只需输入长度的常数倍，
     * 指数级回溯会瞬间冲破预算。
     */
    static boolean matchesWithBudget(Pattern pattern, String input, long budget) {
        return pattern.matcher(new BudgetedCharSequence(input, budget)).matches();
    }

    /** service / logoutUrl / pgtUrl 必须是 http(s) 绝对地址，挡掉 javascript: 等伪协议。 */
    static String requireHttpScheme(String url) {
        URI uri;
        try {
            uri = new URI(url);
        } catch (Exception e) {
            return "service 不是合法 URL：" + e.getMessage();
        }
        if (!uri.isAbsolute()) {
            return "service 必须是绝对 URL";
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            return "service 协议必须是 http 或 https，当前为 " + scheme;
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return "service 缺少主机名";
        }
        return null;
    }

    private String validateLogoutUrl(String raw) {
        String url = trimOrNull(raw);
        if (url == null) {
            return null;
        }
        if (url.length() > 512) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "登出回调地址长度不能超过 512 字符");
        }
        String error = requireHttpScheme(url);
        if (error != null) {
            throw new BizException(ErrorCode.VALIDATION_FAILED, "登出回调地址非法：" + error);
        }
        return url;
    }

    private String normalizeVersion(String value, String fallback) {
        String normalized = trimOrNull(value);
        if (normalized == null) {
            return CasProtocolVersion.parse(fallback).code();
        }
        if (!CasProtocolVersion.isValid(normalized)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "协议版本只能是 1.0 / 2.0 / 3.0，当前为 " + normalized);
        }
        return normalized;
    }

    private String normalizeStatus(String value, String fallback) {
        String normalized = upper(value);
        if (normalized == null) {
            return hasText(fallback) ? fallback : STATUS_ACTIVE;
        }
        if (!STATUSES.contains(normalized)) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "状态只能是 ACTIVE / DISABLED，当前为 " + normalized);
        }
        return normalized;
    }

    /**
     * 「断言签名」在 CAS 侧无法兑现，配置层直接拒绝开启。
     *
     * <p>三重原因：CAS 1.0/2.0/3.0 协议没有为 {@code /serviceValidate} 等校验响应定义签名机制，
     * 标准客户端不会去验签；{@code nxi_cas_service} 没有存放签名密钥/证书的列，
     * 也就无法指定用哪把私钥；类路径上没有任何 XML-DSig 实现，手写规范化（C14N）+ 签名正是
     * {@code ProviderRegistry} 拒绝的那类「会在运行期出错的半吊子适配器」。
     * 与其让这个开关静默无效、让管理员以为响应已被保护，不如在保存时用中文精确拒绝，
     * 并把有真实实现的替代路径指清楚。做法与 {@code SamlSpService} 拒绝 {@code encryptAssertion} 一致。</p>
     */
    private static Integer rejectUnsupportedSigning(Boolean requested) {
        if (!Boolean.TRUE.equals(requested)) {
            return 0;
        }
        throw new BizException(ErrorCode.UNSUPPORTED,
                "当前版本不支持对 CAS 校验响应签名，已禁止开启「断言签名」："
                        + "CAS 1.0/2.0/3.0 协议本身没有为校验响应定义签名机制，标准 CAS 客户端不会验签；"
                        + "nxi_cas_service 也没有存放签名密钥的列，无法指定用哪把私钥签名。"
                        + "需要签名断言请改用 SAML 2.0（SAML 身份提供方下的 SP 配置里 signAssertion 已真实生效）；"
                        + "CAS 侧的报文可信性由「ST 一次性消费 + 校验时与签发时绑定的 service 逐字比对 + 全站 TLS」保证");
    }

    /**
     * attribute_release 只接受字符串数组或 {目标属性名: 源属性名} 对象，两种写法都要校验<b>源属性名</b>。
     *
     * <p>目标名会成为 XML 元素名，叫什么由对端说了算，所以只做字符集限制；源名则要在运行时被
     * {@code CasProtocolService.releaseAttributes} 拿去可释放属性表里取值，取不到就 {@code continue} ——
     * 不报错、不记日志、审计里也看不出来，故障现象是客户端那边「一直没收到某个属性」而我方一切正常。
     * 数组写法里同一个名字既是目标也是源，因此两侧一起校验。</p>
     */
    String serializeAttributeRelease(Object raw, long tenantId) {
        if (raw == null) {
            return null;
        }
        if (raw instanceof Collection<?> collection) {
            List<String> names = new ArrayList<>();
            for (Object item : collection) {
                if (item == null) {
                    continue;
                }
                String name = String.valueOf(item).trim();
                if (name.isEmpty()) {
                    continue;
                }
                if (!isSafeAttributeName(name)) {
                    throw new BizException(ErrorCode.VALIDATION_FAILED,
                            "属性名只能包含字母、数字、下划线、点、连字符：" + name);
                }
                names.add(name);
            }
            requireReleasableSources(tenantId, names);
            return JsonUtils.toJson(names);
        }
        if (raw instanceof Map<?, ?> map) {
            Map<String, String> normalized = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (entry.getKey() == null) {
                    continue;
                }
                String target = String.valueOf(entry.getKey()).trim();
                if (target.isEmpty()) {
                    continue;
                }
                if (!isSafeAttributeName(target)) {
                    throw new BizException(ErrorCode.VALIDATION_FAILED,
                            "属性名只能包含字母、数字、下划线、点、连字符：" + target);
                }
                Object rawSource = entry.getValue();
                if (rawSource instanceof Collection<?> || rawSource instanceof Object[]
                        || rawSource instanceof Map<?, ?>) {
                    // 对象写法的值是「单个源属性名」，不是数组。原来这里直接 String.valueOf，
                    // 数组会被拼成 "[username]" 这样的字面量，于是后面的校验报的是
                    // 「源属性名 [username] 取不到值」——而 username 明明就在可用清单里，
                    // 报错的矛头指向了错误的字段，管理员照着改能改到怀疑人生。
                    throw new BizException(ErrorCode.VALIDATION_FAILED,
                            "属性映射的值必须是单个源属性名（字符串），不能是数组或对象：" + target);
                }
                String source = rawSource == null ? target : String.valueOf(rawSource).trim();
                normalized.put(target, source.isEmpty() ? target : source);
            }
            requireReleasableSources(tenantId, normalized.values());
            return JsonUtils.toJson(normalized);
        }
        throw new BizException(ErrorCode.VALIDATION_FAILED,
                "attributeRelease 只能是字符串数组或对象，不能是 " + raw.getClass().getSimpleName());
    }

    /**
     * 源属性名必须能在运行时取到值，否则那条属性会被静默跳过。
     *
     * <p>可用词表 = 字段目录里的 casAttribute（{@code CasProtocolService.RELEASABLE_FIELDS}
     * 加本租户扩展字段）再并上本租户启用中的协议桥接规则产出的目标名。
     * 桥接把上游 claim 改名之后，改名后的名字同样是合法源名；
     * 只按字段目录校验会拒绝一份运行时本来跑得通的配置，而管理员从报错里看不出自己错在哪。
     * 下拉框刻意不列桥接目标名：它们随应用而异，而一份 CAS 服务配置对应哪个应用是运行时才定的。</p>
     */
    private void requireReleasableSources(long tenantId, Collection<String> sources) {
        if (sources == null || sources.isEmpty()) {
            return;
        }
        Set<String> supported = new LinkedHashSet<>(fieldCatalog.names(CasAttributeFieldProvider.USAGE, tenantId));
        supported.addAll(bridgeService.bridgedClaimNames(tenantId));
        List<String> unknown = sources.stream()
                .filter(name -> !supported.contains(name))
                .distinct()
                .toList();
        if (!unknown.isEmpty()) {
            throw new BizException(ErrorCode.VALIDATION_FAILED,
                    "CAS 属性释放的源属性名 " + unknown + " 在运行时取不到值，该属性会被静默跳过（不报错也不记日志）；"
                            + "可用取值 " + supported + "（含本租户扩展字段与协议桥接改名后的属性名）");
        }
    }

    /** 属性名会成为 XML 元素名，必须限制字符集，避免生成非法 XML。 */
    static boolean isSafeAttributeName(String name) {
        if (name == null || name.isEmpty() || name.length() > 64) {
            return false;
        }
        char first = name.charAt(0);
        if (!Character.isLetter(first) && first != '_') {
            return false;
        }
        for (int i = 1; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '_' && c != '.' && c != '-') {
                return false;
            }
        }
        return true;
    }

    /**
     * allowed_proxies 只接受 https URL 前缀，或 {@code regex:} 开头的正则。
     * 保存时就编译校验，避免运行时才发现正则写错。
     */
    private String serializeAllowedProxies(List<String> raw) {
        if (raw == null) {
            return null;
        }
        List<String> entries = new ArrayList<>();
        for (String item : raw) {
            String entry = trimOrNull(item);
            if (entry == null) {
                continue;
            }
            if (entry.length() > 512) {
                throw new BizException(ErrorCode.VALIDATION_FAILED, "pgtUrl 白名单条目长度不能超过 512 字符");
            }
            if (entry.startsWith(PROXY_REGEX_PREFIX)) {
                validatePattern(entry.substring(PROXY_REGEX_PREFIX.length()));
            } else {
                URI uri;
                try {
                    uri = new URI(entry);
                } catch (Exception e) {
                    throw new BizException(ErrorCode.VALIDATION_FAILED,
                            "pgtUrl 白名单条目不是合法 URL：" + entry);
                }
                String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
                if (!scheme.equals("https")) {
                    throw new BizException(ErrorCode.VALIDATION_FAILED,
                            "pgtUrl 白名单条目必须是 https：" + entry);
                }
                if (uri.getHost() == null || uri.getHost().isBlank()) {
                    throw new BizException(ErrorCode.VALIDATION_FAILED,
                            "pgtUrl 白名单条目缺少主机名：" + entry);
                }
            }
            entries.add(entry);
        }
        return JsonUtils.toJson(entries);
    }

    private long resolveTenantScope(Long requested) {
        long current = TenantContext.tenantId();
        if (requested == null || requested == current) {
            return current;
        }
        if (!SecurityUtils.isPlatformAdmin()) {
            throw new BizException(ErrorCode.TENANT_FORBIDDEN);
        }
        return requested;
    }

    private void audit(CasServiceRecord record, String eventType, String action,
                       AuditResult result, Object before, Object after) {
        AuditEvent event = AuditEvent.builder()
                .tenantId(record.getTenantId())
                .category(AuditCategory.CONFIG)
                .eventType(eventType)
                .action(action)
                .result(result)
                .severity(AuditSeverity.INFO)
                .actorType("USER")
                .actorId(SecurityUtils.currentUserId() == null ? null : String.valueOf(SecurityUtils.currentUserId()))
                .actorName(SecurityUtils.currentUsername())
                .actorIp(TenantContext.ip())
                .targetType("CAS_SERVICE")
                .targetId(String.valueOf(record.getId()))
                .targetName(record.getName())
                .resource("cas-service")
                .beforeValue(before)
                .afterValue(after)
                .build();
        event.addDetail("serviceUrlPattern", record.getServiceUrlPattern());
        event.addDetail("protocolVersion", record.getProtocolVersion());
        auditService.record(event);
    }

    private static String abbreviate(String value) {
        if (value == null) {
            return "";
        }
        String cleaned = value.replace("\u0000", "\\0");
        return cleaned.length() <= 40 ? cleaned : cleaned.substring(0, 40) + "...";
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private static String upper(String value) {
        return hasText(value) ? value.trim().toUpperCase(Locale.ROOT) : null;
    }

    private static String trimOrNull(String value) {
        return hasText(value) ? value.trim() : null;
    }

    /** 回溯预算耗尽信号。 */
    static class ReDoSBudgetExceededException extends RuntimeException {
        ReDoSBudgetExceededException(long budget) {
            super("regex backtracking budget exceeded: " + budget);
        }
    }

    /** 统计 charAt 调用次数，超预算即抛异常，从而中断正则引擎的回溯。 */
    static final class BudgetedCharSequence implements CharSequence {

        private final String delegate;
        private final long budget;
        private long calls;

        BudgetedCharSequence(String delegate, long budget) {
            this.delegate = delegate;
            this.budget = budget;
        }

        @Override
        public int length() {
            return delegate.length();
        }

        @Override
        public char charAt(int index) {
            if (++calls > budget) {
                throw new ReDoSBudgetExceededException(budget);
            }
            return delegate.charAt(index);
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return new BudgetedCharSequence(delegate.substring(start, end), budget);
        }

        @Override
        public String toString() {
            return delegate;
        }
    }
}
