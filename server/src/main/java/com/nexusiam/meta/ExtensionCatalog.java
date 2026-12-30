package com.nexusiam.meta;

import com.nexusiam.mfa.impl.MfaPolicyService;
import com.nexusiam.mfa.impl.factor.PushSenderRegistry;
import com.nexusiam.sso.federation.provider.ProviderRegistry;
import com.nexusiam.sso.federation.vo.ProviderCatalogVO;
import com.nexusiam.storage.StorageProvider;
import com.nexusiam.sync.service.IdentitySourceService;
import com.nexusiam.sync.vo.ConnectorCapabilityVO;
import com.nexusiam.sync.vo.SourceTypeVO;
import com.nexusiam.template.mail.MailConfigService;
import com.nexusiam.template.sms.SmsSenders;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 扩展点目录：将分布在六个模块中的注册表汇总为一张记录平台支持哪些扩展、当前启用哪些扩展的表。
 *
 * <p><b>只读聚合，不新增任何机制。</b>可插拔机制本身已经存在：身份源实现
 * {@code IdentitySourceConnector}、上游登录实现 {@code ProviderAdapter}、短信实现
 * {@code SmsSender}、推送实现 {@code PushSender}、存储实现 {@code StorageProvider}，
 * 注册为 Spring Bean 即被对应的 Registry 接收，引擎代码无需修改。缺少的是<b>可见性</b>：
 * 管理员无法在单一位置确认哪些扩展点有实现、哪些刻意留空、
 * 以及各扩展点的配置入口。本类提供该层。</p>
 *
 * <p><b>刻意不做运行期装载</b>：不上传 jar、不在线编辑脚本、不热加载类。平台管理员的权限已覆盖
 * 所有租户的身份数据，增加任意代码执行入口会将修改配置的能力扩大为在 IAM 进程内执行任意代码，
 * 而该进程持有签名私钥与主密钥。扩展一律通过发版引入。
 *
 * <p>每一项的可用性取自<b>对应模块自身的真实来源</b>，不另维护清单：身份源取
 * {@link IdentitySourceService#types()}（已对齐 DDL 声明与进程内注册），上游取
 * {@link ProviderRegistry#catalogs()}，短信与推送取各自 Registry 的 {@code supports}。
 * 另建副本会导致新增实现后本页漏项，或本页显示可用而实际无法发送。</p>
 */
@Component
@RequiredArgsConstructor
public class ExtensionCatalog {

    private final IdentitySourceService identitySourceService;
    private final ProviderRegistry providerRegistry;
    private final PushSenderRegistry pushSenderRegistry;
    private final SmsSenders.SmsDispatchService smsDispatchService;
    private final List<StorageProvider> storageProviders;

    /** 展示名。取不到就回落类型码本身，新增实现时显示英文码而不是空白。 */
    private static final Map<String, String> CONNECTOR_LABELS = Map.of(
            "LDAP", "LDAP 目录",
            "AD", "Active Directory",
            "DINGTALK", "钉钉通讯录",
            "FEISHU", "飞书通讯录",
            "WECOM", "企业微信通讯录",
            "SCIM", "SCIM 2.0",
            "CSV", "CSV 文件",
            "DATABASE", "关系型数据库");

    private static final Map<String, String> SMS_LABELS = Map.of(
            "ALIYUN", "阿里云短信",
            "TENCENT", "腾讯云短信",
            "HUAWEI", "华为云短信",
            "CUSTOM", "自定义 HTTP 网关",
            "MOCK", "Mock 空实现");

    private static final Map<String, String> MAIL_LABELS = Map.of(
            "SMTP", "SMTP 邮件服务器",
            "SENDGRID", "SendGrid",
            "ALIYUN_DM", "阿里云邮件推送",
            "TENCENT_SES", "腾讯云邮件推送");

    private static final Map<String, String> PUSH_LABELS = Map.of(
            "INTERNAL", "站内推送",
            "DINGTALK", "钉钉工作通知",
            "FEISHU", "飞书消息卡片",
            "WECOM", "企业微信应用消息");

    private static final Map<String, String> STORAGE_LABELS = Map.of(
            "LOCAL", "本地磁盘",
            "S3", "S3 兼容对象存储");

    public List<ExtensionPointVO> points() {
        List<ExtensionPointVO> points = new ArrayList<>(6);
        points.add(identitySources());
        points.add(upstreamProviders());
        points.add(mfaPush());
        points.add(sms());
        points.add(mail());
        points.add(storage());
        return points;
    }

    // ============================== 六个扩展点 ==============================

    private ExtensionPointVO identitySources() {
        List<ExtensionPointVO.Item> items = new ArrayList<>();
        for (SourceTypeVO source : identitySourceService.types()) {
            items.add(ExtensionPointVO.Item.builder()
                    .type(source.type())
                    .label(CONNECTOR_LABELS.getOrDefault(source.type(), source.type()))
                    .available(source.available())
                    .unavailableReason(source.available() ? null : "DDL 允许该类型，但当前进程没有注册对应的连接器")
                    .capabilities(capabilityLabels(source.capabilities()))
                    .build());
        }
        return ExtensionPointVO.builder()
                .code("IDENTITY_SOURCE")
                .name("身份源连接器")
                .description("从外部系统把组织与人员拉进 IAM，并可反向推送变更。决定「身份源」能选哪些类型、"
                        + "每种类型能不能同步组织与角色权限。")
                .howToExtend("实现 IdentitySourceConnector 接口并注册为 Spring Bean，ConnectorRegistry 启动时按 type 收走；"
                        + "配置键契约在 SourceConfigValidator 里补一份。需要发版。")
                .configRoute("/sync/identity-sources")
                .configPermission("idsource:read")
                .items(items)
                .build();
    }

    private ExtensionPointVO upstreamProviders() {
        List<ExtensionPointVO.Item> items = new ArrayList<>();
        for (ProviderCatalogVO provider : providerRegistry.catalogs()) {
            List<String> capabilities = new ArrayList<>(2);
            if (provider.getGroup() != null) {
                capabilities.add(groupLabel(provider.getGroup()));
            }
            if (provider.isSupportsPkce()) {
                capabilities.add("支持 PKCE");
            }
            items.add(ExtensionPointVO.Item.builder()
                    .type(provider.getType())
                    .label(provider.getLabel())
                    .available(provider.isAvailable())
                    .unavailableReason(provider.getUnavailableReason())
                    .capabilities(capabilities)
                    .build());
        }
        return ExtensionPointVO.builder()
                .code("UPSTREAM_IDP")
                .name("上游身份提供方")
                .description("登录页上「用某某账号登录」那些按钮背后的适配器。决定门户能接哪些外部 IdP 与社交登录。")
                .howToExtend("实现 ProviderAdapter 接口并注册为 Spring Bean，ProviderRegistry 启动时按 type 收走；"
                        + "若该类型列在 ProviderRegistry.UNSUPPORTED 里，必须同时摘掉，否则启动即失败。需要发版。")
                .configRoute("/sso/upstream-idps")
                .configPermission("upstream:read")
                .items(items)
                .build();
    }

    private ExtensionPointVO mfaPush() {
        List<ExtensionPointVO.Item> items = new ArrayList<>();
        for (String provider : MfaPolicyService.supportedPushProviders()) {
            boolean available = pushSenderRegistry.supports(provider);
            items.add(ExtensionPointVO.Item.builder()
                    .type(provider)
                    .label(PUSH_LABELS.getOrDefault(provider, provider))
                    .available(available)
                    .unavailableReason(available ? null : "策略里声明了该通道，但当前进程没有注册发送实现")
                    .capabilities(pushCapabilities(provider))
                    .build());
        }
        return ExtensionPointVO.builder()
                .code("MFA_PUSH")
                .name("MFA 推送通道")
                .description("PUSH 因子把批准/拒绝卡片送到哪里。决定 MFA 策略的推送通道下拉能选哪些值。")
                .howToExtend("实现 PushSender 接口并注册为 Spring Bean；通道码同时加进 ImPushSenders.DECLARED_PROVIDERS。"
                        + "PushSenderRegistry 启动时严格比对两份清单，缺一即启动失败。需要发版。")
                .configRoute("/security/mfa-policies")
                .configPermission("mfa:read")
                .items(items)
                .build();
    }

    private ExtensionPointVO sms() {
        List<ExtensionPointVO.Item> items = new ArrayList<>();
        for (String provider : SmsSenders.SmsDispatchService.DECLARED_PROVIDERS) {
            boolean available = smsDispatchService.supports(provider);
            items.add(ExtensionPointVO.Item.builder()
                    .type(provider)
                    .label(SMS_LABELS.getOrDefault(provider, provider))
                    .available(available)
                    .unavailableReason(available ? null : "配置里声明了该服务商，但当前进程没有注册发送实现")
                    .capabilities("MOCK".equals(provider) ? List.of("只记日志，不真实发送") : List.of())
                    .build());
        }
        return ExtensionPointVO.builder()
                .code("SMS")
                .name("短信服务商")
                .description("短信验证码与短信通知走哪家网关。决定「短信通道」能选哪些服务商。")
                .howToExtend("实现 SmsSenders.SmsSender 接口并注册为 Spring Bean；服务商码同时加进 DECLARED_PROVIDERS。"
                        + "SmsDispatchService 启动时严格比对两份清单，缺一即启动失败。需要发版。")
                .configRoute("/notify/sms-configs")
                .configPermission("sms:read")
                .items(items)
                .build();
    }

    /**
     * 邮件服务商。
     *
     * <p>该扩展点与其余五个不同：投递不按 Bean 分派，而是 {@code MailDispatchService.send} 中的
     * 一个 switch，四个分支各有真实实现，因此可用性直接取自 {@code MailConfigService.PROVIDERS}。
     * 此处显式说明该差别，避免按「实现接口 + 注册 Bean」的方式新增邮件服务商而不生效。</p>
     */
    private ExtensionPointVO mail() {
        List<ExtensionPointVO.Item> items = new ArrayList<>();
        for (String provider : MailConfigService.PROVIDERS) {
            items.add(ExtensionPointVO.Item.builder()
                    .type(provider)
                    .label(MAIL_LABELS.getOrDefault(provider, provider))
                    .available(true)
                    .capabilities(List.of())
                    .build());
        }
        return ExtensionPointVO.builder()
                .code("MAIL")
                .name("邮件服务商")
                .description("验证码邮件、通知邮件与邮件模板测试发送走哪家。决定「邮件通道」能选哪些服务商。")
                .howToExtend("在 MailDispatchService.send 的 switch 里加一支真实投递实现，"
                        + "并把服务商码加进 MailConfigService.PROVIDERS。这一位不是按 Bean 分派的。需要发版。")
                .configRoute("/notify/mail-configs")
                .configPermission("mail:read")
                .items(items)
                .build();
    }

    private ExtensionPointVO storage() {
        List<ExtensionPointVO.Item> items = new ArrayList<>();
        for (StorageProvider provider : storageProviders) {
            boolean available = provider.available();
            items.add(ExtensionPointVO.Item.builder()
                    .type(provider.type())
                    .label(STORAGE_LABELS.getOrDefault(provider.type(), provider.type()))
                    .available(available)
                    // 与前几位的「没有实现」不同：适配器在进程里，只是配置不足以启用
                    .unavailableReason(available ? null : "适配器已内置，但当前配置不足以启用，请在对象存储页补齐后测试连接")
                    .capabilities("S3".equals(provider.type())
                            ? List.of("MinIO / 阿里云 OSS / 腾讯云 COS 通用", "预签名 URL")
                            : List.of("预签名 URL"))
                    .build());
        }
        return ExtensionPointVO.builder()
                .code("STORAGE")
                .name("对象存储")
                .description("Logo、登录背景、头像与导入导出文件落在哪里。决定资产上传与预览地址走本地磁盘还是对象存储。")
                .howToExtend("实现 StorageProvider 接口并注册为 Spring Bean，StorageService 按 type 收走；"
                        + "S3 兼容协议的服务商不必新增实现，改配置即可。需要发版。")
                .configRoute("/platform/storage")
                .configPermission("storage:read")
                .items(items)
                .build();
    }

    // ============================== 文案折算 ==============================

    /**
     * 七个能力位 → 中文标签。
     *
     * <p>放在服务端折算：能力位到标签的映射属于契约的一部分，前端各自翻译会在新增能力位时漏项，
     * 且漏项不报错、只是少一条标签。</p>
     */
    private static List<String> capabilityLabels(ConnectorCapabilityVO capabilities) {
        if (capabilities == null) {
            return List.of();
        }
        List<String> labels = new ArrayList<>(7);
        if (capabilities.full()) {
            labels.add("全量拉取");
        }
        if (capabilities.incremental()) {
            labels.add("增量拉取");
        }
        if (capabilities.org()) {
            labels.add("组织树");
        }
        if (capabilities.authorization()) {
            labels.add("角色与权限点");
        }
        if (capabilities.push()) {
            labels.add("反向推送");
        }
        if (capabilities.remoteDelete()) {
            labels.add("源端删除");
        }
        if (capabilities.paging()) {
            labels.add("分页拉取");
        }
        return labels;
    }

    private static List<String> pushCapabilities(String provider) {
        return "INTERNAL".equals(provider)
                ? List.of("站内信 + 门户轮询", "不依赖移动端 SDK")
                : List.of("真实出网的工作通知卡片", "无需接厂商回调");
    }

    private static String groupLabel(String group) {
        return switch (group) {
            case "SOCIAL" -> "社交登录";
            case "ENTERPRISE" -> "企业协议";
            case "STANDARD" -> "标准协议";
            default -> group;
        };
    }
}