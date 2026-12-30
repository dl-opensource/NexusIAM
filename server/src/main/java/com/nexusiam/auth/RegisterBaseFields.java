package com.nexusiam.auth;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.identity.dto.UserCreateRequest;
import com.nexusiam.meta.BaseUserFields;
import com.nexusiam.meta.IamFieldOption;

import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiConsumer;

/**
 * 注册页可配置、且确实会写进 {@code nxi_user} 资料列的字段名。
 *
 * <p>这张表是「注册字段的值最终落到哪里」的唯一判据：{@link RegisterService#splitExtras}
 * 按它把 extras 分流成三路（资料列 / 扩展属性 / 注册快照），{@link RegisterFieldProvider}
 * 按它给控制台的字段名下拉框提供候选。分别定义会使下拉框出现可选但无法保存的字段。</p>
 *
 * <p>不在表内的字段只落进 {@code extra.registration.fields} 这个 JSON 快照，不写资料列：
 * 例如「真实姓名」若只进快照，值已接收但用户列表的真实姓名列仍为空，界面上看不出异常。</p>
 *
 * <p>{@link #EXCLUDED} 与 {@link #FIELDS} 一起构成对 {@link UserCreateRequest} 每个字段的完整声明，
 * 由 {@code RegisterBaseFieldsTest} 逐项核对：为建号请求新增字段而未在此声明时，测试会失败。</p>
 */
final class RegisterBaseFields {

    private RegisterBaseFields() {
    }

    /**
     * 一个可写的资料列。
     *
     * <p>{@code maxLength} 取自 DDL 的列宽。长度必须在此校验，不能依赖
     * {@link UserCreateRequest} 上的 {@code @Size}：{@link RegisterService} 手工构造请求
     * 并直接调用 {@code UserService.create}，不经过控制器边界的 Bean Validation，
     * 超长值会到达 MySQL 并报 "Data too long for column"，注册者收到 500。</p>
     */
    private record Field(String hint, int maxLength, boolean date, BiConsumer<UserCreateRequest, Object> writer) {
    }

    private static final Map<String, Field> FIELDS = fields();
    private static final Map<String, String> EXCLUDED = excluded();

        /** 门户的日期控件是 {@code <input type="date">}，提交值为 ISO；后两种是配成 text 时的手工输入写法。 */
    private static final List<DateTimeFormatter> DATE_FORMATS = List.of(
            DateTimeFormatter.ISO_LOCAL_DATE,
            DateTimeFormatter.ofPattern("uuuu/M/d"),
            DateTimeFormatter.ofPattern("uuuu.M.d"));

    static Set<String> names() {
        return FIELDS.keySet();
    }

    static boolean handles(String name) {
        return name != null && FIELDS.containsKey(name.trim());
    }

    static Map<String, String> exclusions() {
        return EXCLUDED;
    }

    /** 字段目录候选：只给写进去的，中文名与分组沿用 {@link BaseUserFields}，hint 说明落到哪一列。 */
    static List<IamFieldOption> options() {
        List<IamFieldOption> options = new ArrayList<>(FIELDS.size());
        FIELDS.forEach((name, field) -> options.add(BaseUserFields.find(name).withHint(field.hint())));
        return options;
    }

    /**
     * 把一个注册字段的标量值写进建号请求，同时执行长度与日期校验。
     *
     * <p>调用点在 {@code UserService.create} 之前，因此此处抛出 {@link BizException} 不会留下
     * 部分写入的账号，注册者收到可据以修正的中文提示。</p>
     */
    static void apply(UserCreateRequest request, String name, String value) {
        String key = name.trim();
        Field field = FIELDS.get(key);
        if (field == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "不是可写入用户资料的注册字段: " + name);
        }
        String label = BaseUserFields.find(key).label();
        if (field.date()) {
            // 日期字段不校验长度：能解析成 LocalDate 即可存入 DATE 列，无法存入的一律是格式问题。
            // 先校验长度时，「二零零零年一月三十一日」会被报成「最长 10 个字符」，指向错误的修正方向
            field.writer().accept(request, parseDate(label, value));
            return;
        }
        if (value.length() > field.maxLength()) {
            throw new BizException(ErrorCode.BAD_REQUEST,
                    label + "最长 " + field.maxLength() + " 个字符，当前填了 " + value.length() + " 个");
        }
        field.writer().accept(request, value);
    }

    private static LocalDate parseDate(String label, String value) {
        for (DateTimeFormatter formatter : DATE_FORMATS) {
            LocalDate parsed = parseWith(formatter, value);
            if (parsed != null) {
                return parsed;
            }
        }
        throw new BizException(ErrorCode.BAD_REQUEST, label + "的日期格式不正确，应为 yyyy-MM-dd: " + value);
    }

    /** 逐个格式试；返回 null 只表示这一个格式不匹配，是否继续试由 {@link #parseDate} 决定。 */
    private static LocalDate parseWith(DateTimeFormatter formatter, String value) {
        try {
            return LocalDate.parse(value, formatter);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static Map<String, Field> fields() {
        Map<String, Field> map = new LinkedHashMap<>();
        put(map, "realName", 64, false, "写入用户资料列 nxi_user.real_name",
                (request, value) -> request.setRealName((String) value));
        put(map, "nickname", 64, false,
                "写入用户资料列 nxi_user.nickname；留空时注册流程用显示名兜底",
                (request, value) -> request.setNickname((String) value));
        put(map, "gender", 16, false,
                "写入用户资料列 nxi_user.gender；库里是自由文本，取值范围由这个字段的候选项决定",
                (request, value) -> request.setGender((String) value));
        put(map, "birthDate", 10, true, "写入用户资料列 nxi_user.birth_date，格式 yyyy-MM-dd",
                (request, value) -> request.setBirthDate((LocalDate) value));
        put(map, "locale", 16, false,
                "写入用户资料列 nxi_user.locale，形如 zh-CN，决定这个账号默认看到的界面语言",
                (request, value) -> request.setLocale((String) value));
        put(map, "timezone", 64, false,
                "写入用户资料列 nxi_user.timezone，形如 Asia/Shanghai",
                (request, value) -> request.setTimezone((String) value));
        put(map, "employeeNo", 64, false,
                "写入用户资料列 nxi_user.employee_no；配了身份源同步时以下一次同步的结果为准",
                (request, value) -> request.setEmployeeNo((String) value));
        put(map, "jobTitle", 128, false,
                "写入用户资料列 nxi_user.job_title；配了身份源同步时以下一次同步的结果为准",
                (request, value) -> request.setJobTitle((String) value));
                // 不用 Map.copyOf：它会打乱 LinkedHashMap 的顺序，使下拉框里的字段顺序每次启动都不同
        return Collections.unmodifiableMap(map);
    }

    private static void put(Map<String, Field> map, String name, int maxLength, boolean date,
                            String hint, BiConsumer<UserCreateRequest, Object> writer) {
        map.put(name, new Field(hint, maxLength, date, writer));
    }

    /**
     * 建号请求里刻意不开放给自助注册的字段，以及各自的原因。
     *
     * <p>写在代码里而不是只写在测试里，使「为什么不能选」可被直接读到：
     * 后续开放 {@code status} 时，应先看到它会绕过管理员激活审批。</p>
     */
    private static Map<String, String> excluded() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("username", "RegisterRequest 的一级字段，注册流程单独校验唯一性与字符集，不走 extras");
        map.put("password", "RegisterRequest 的一级字段，还要过口令策略校验，不能当普通文本收");
        map.put("email", "RegisterRequest 的一级字段，还要接验证码核验归属，并参与查重");
        map.put("mobile", "RegisterRequest 的一级字段，还要做号码规整、验证码核验归属，并参与查重");
        map.put("mobileCountryCode", "RegisterRequest 的一级字段，与手机号一起规整后入库，缺省 +86");
        map.put("displayName", "RegisterRequest 的一级字段，门户与各应用默认展示它，同时兜底 nickname");
        map.put("avatar", "注册者填的是任意 URL，门户会把它渲染成 img src；头像应当走资产上传，注册页也没有图片控件");
        map.put("hireDate", "HR 权威数据，自填可以伪造工龄，由身份源同步或管理员录入");
        map.put("leaveDate", "HR 权威数据，自填离职日期会让账号看起来已经离职，影响审查与授权判断");
        map.put("primaryOrgId", "自填就能把自己挂进任意组织，而组织是授权策略与数据可见范围的作用域");
        map.put("orgIds", "兼职组织列表，同 primaryOrgId，属于管理员与同步器的决定");
        map.put("status", "自填 ACTIVE 就直接绕过了 needVerify 的管理员激活审批");
        map.put("userType", "EMPLOYEE / CONTRACTOR / SERVICE / GUEST 会进授权策略的判断条件，不能由注册者自己挑");
        map.put("externalId", "身份源里的唯一标识，自行填写会与同步器写入的值冲突，导致下一次同步匹配到错误用户");
        map.put("rawPassword", "口令走 RegisterRequest.password，经口令策略校验后由 PasswordService 建凭证");
        map.put("mustChangePassword", "自助注册的口令是注册者自己设的，注册流程恒置 false，不能由请求决定");
        map.put("attributes", "扩展属性容器整体，按属性键逐个开放，不整体接收");
        map.put("remark", "管理员批注，不该由被批注的人自己写");
        return Collections.unmodifiableMap(map);
    }
}
