package com.nexusiam.template.render;

import com.nexusiam.meta.IamFieldOption;
import com.nexusiam.meta.IamFieldProvider;
import com.nexusiam.template.TemplateService;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 消息模板里可以直接写的变量词表（占位符插入器用）。
 *
 * <p>名字一律取自 {@link TemplateService#AUTO_INJECTED_VARIABLES}，也就是
 * {@code TemplateService.renderTemplate} 在渲染前自动注入上下文的那八个变量。
 * 写法遵循 {@link PlaceholderResolver}：{@code {{name}}} 在任意位置替换，
 * {@code ${name}} 只替换 HTML 标签之外的独立表达式（标签里的 {@code th:text="${x}"} 留给 Thymeleaf）。</p>
 *
 * <p>这份清单<b>只</b>包含每个模板都可取得的那八个。此外还有两类变量不在此处，也刻意不在此处：</p>
 * <ul>
 *   <li>每个模板自行声明的变量，存在 {@code nxi_msg_template.variables} 这个 JSON 列里，
 *       随场景而变（治理模板的 {@code reviewUrl}、验证码模板的 {@code code}……）。
 *       控制台从模板行本身读取它们，插入同一个插入器；
 *       放进字段目录即要求所有场景共用一份变量清单，而各场景的变量并不共用。</li>
 *   <li>{@code user.name} 这一类带命名空间的写法。后端<b>没有</b>任何地方往渲染上下文里放
 *       名为 {@code user} 的对象，{@code {{user.name}}} 永远取不到值。
 *       {@code PlaceholderResolver} 的点路径只对「调用方确实传入了一个嵌套 Map」有效，
 *       不是通用的用户字段命名空间，因此此处不提供这类候选项——
 *       提供后只会使管理员写出渲染后原样留在正文里的占位符。</li>
 * </ul>
 */
@Component
public class TemplateVariableProvider implements IamFieldProvider {

    public static final String USAGE = "templateVar";

    /** 这两组与 IAM 用户字段的分组无关：模板变量描述品牌与运行环境，不是用户资料。 */
    private static final String GROUP_BRAND = "品牌定制";
    private static final String GROUP_RUNTIME = "运行环境";

    /**
     * 取不到值时的行为，必须对模板作者可见：
     * {@code PlaceholderResolver} 对未知/为 null 的变量<b>原样保留</b>占位符，
     * 因此收件人会在邮件里直接看到 {@code {{logoUrl}}} 这串字符。
     */
    private static final String NULL_TRAP = "取不到值时占位符会原样留在正文里，收件人直接看到这串花括号";

    private static final Map<String, IamFieldOption> VARIABLES = variables();

    @Override
    public String usage() {
        return USAGE;
    }

    @Override
    public List<IamFieldOption> options(Long tenantId) {
        // 与租户无关：这八个变量的名字在所有租户下都一样，值才是渲染时按租户品牌配置取的
        List<IamFieldOption> options = new ArrayList<>();
        for (String name : TemplateService.AUTO_INJECTED_VARIABLES) {
            IamFieldOption option = VARIABLES.get(name);
            if (option == null) {
                // renderTemplate 新注入了变量但未在此登记时，插入器会缺一项，
                // 管理员只能通过阅读源码得知其存在
                throw new IllegalStateException("模板自动注入变量缺少描述: " + name);
            }
            options.add(option);
        }
        return options;
    }

    private static Map<String, IamFieldOption> variables() {
        Map<String, IamFieldOption> map = new LinkedHashMap<>();
        put(map, "platformName", "平台名称", GROUP_BRAND,
                "取自生效的品牌配置（租户没配就回落到平台级，再没有就是 NexusIAM），一般不会为空；"
                        + "调用方渲染时传了同名变量则以传入的为准");
        put(map, "companyName", "公司/租户名称", GROUP_BRAND,
                "租户的显示名，没配显示名就用租户名；渲染平台级模板（tenant_id=0）或该租户还没有品牌配置时它是空的，"
                        + NULL_TRAP);
        put(map, "logoUrl", "Logo 地址", GROUP_BRAND,
                "优先取品牌配置里的邮件专用 Logo，没配则回落到浅色 Logo；两张图都没传时它是空的，"
                        + NULL_TRAP + "，所以模板里放 <img src=\"{{logoUrl}}\"> 之前先确认品牌配置里传了图");
        put(map, "primaryColor", "主题色", GROUP_BRAND,
                "品牌配置里的主色（形如 #111111），常用于标题与按钮背景；品牌配置存在但该字段被清空时同样是空的");
        put(map, "copyright", "版权文案", GROUP_BRAND,
                "品牌配置里的版权文本，通常与 currentYear 一起放在页脚；没配时它是空的，" + NULL_TRAP);
        put(map, "currentYear", "当前年份", GROUP_RUNTIME,
                "渲染那一刻的年份（服务器本地时区），字符串形式，例如 2026；恒有值");
        put(map, "baseUrl", "服务基地址", GROUP_RUNTIME,
                "配置项 nexusiam.base-url，指向后端服务而不是控制台前端地址，拼接口链接或后端渲染的落地页时用它；"
                        + "想链到控制台页面请用模板自己声明的链接变量（那类相对路径会被改写成控制台绝对地址）");
        put(map, "unsubscribeUrl", "退订链接", GROUP_RUNTIME,
                "baseUrl + /unsubscribe?tenantId=…&code=模板编码，落地页由后端渲染；"
                        + "只有打开「退订开关」的邮件模板才该放它，否则用户点进去会看到一个并未启用的退订页");
        return Collections.unmodifiableMap(map);
    }

    private static void put(Map<String, IamFieldOption> map, String name, String label, String group, String hint) {
        map.put(name, IamFieldOption.of(name, label, group, "text", hint));
    }
}
