package com.nexusiam.sync.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.Data;

import java.util.List;
import java.util.Map;

/**
 * 身份源保存请求（创建与更新共用）。
 *
 * <p>{@code config} 的形状随 {@code type} 变化，Bean Validation 无法表达，
 * 由 {@code SourceConfigValidator} 在服务层按连接器实际读取的键做校验。</p>
 *
 * <p>更新时凭据字段可以省略或回传掩码 {@code ******}，表示「保持原值不变」。</p>
 */
@Data
@Schema(description = "身份源保存请求")
public class IdentitySourceSaveRequest {

    @NotBlank(message = "身份源编码不能为空")
    @Pattern(regexp = "^[A-Za-z0-9_-]{1,64}$", message = "身份源编码只允许字母、数字、下划线与中划线")
    @Schema(description = "租户内唯一编码", example = "corp-ldap")
    private String code;

    @NotBlank(message = "身份源名称不能为空")
    @Size(max = 128, message = "身份源名称最长 128 字符")
    private String name;

    @NotBlank(message = "身份源类型不能为空")
    @Pattern(regexp = "LDAP|AD|DINGTALK|FEISHU|WECOM|SCIM|CSV|DATABASE",
            message = "身份源类型只允许 LDAP/AD/DINGTALK/FEISHU/WECOM/SCIM/CSV/DATABASE")
    @Schema(description = "身份源类型", example = "LDAP")
    private String type;

    @Pattern(regexp = "INBOUND|OUTBOUND|BIDIRECTIONAL", message = "同步方向非法")
    @Schema(description = "INBOUND/OUTBOUND/BIDIRECTIONAL", defaultValue = "INBOUND")
    private String direction;

    @Schema(description = "同步数据分类：USER/ORG/USER_ORG/ROLE/PERMISSION/ROLE_PERMISSION 的多选集合；"
        + "留空表示不按分类过滤、沿用连接器能力全部同步（与本列新增前一致）",
            example = "[\"USER\",\"ORG\"]")
    private List<String> dataTypes;

    @NotNull(message = "连接配置不能为空")
    @Schema(description = "连接配置 JSON，形状随 type 变化；凭据字段服务端加密存储")
    private Map<String, Object> config;

    @Schema(description = "源字段 → IAM 字段映射，支持扁平映射、对象规则与 rules 数组三种写法")
    private Map<String, Object> fieldMapping;

    @Pattern(regexp = "FULL|INCREMENTAL|REALTIME", message = "同步模式非法")
    @Schema(description = "FULL/INCREMENTAL/REALTIME", defaultValue = "FULL")
    private String syncMode;

    @Pattern(regexp = "SOURCE_WINS|IAM_WINS|FIELD_MERGE", message = "冲突策略非法")
    @Schema(description = "SOURCE_WINS/IAM_WINS/FIELD_MERGE", defaultValue = "SOURCE_WINS")
    private String conflictStrategy;

    @Schema(description = "FIELD_MERGE 策略下允许被源覆盖的字段名列表")
    private List<String> mergeFields;

    @Size(max = 64, message = "cron 表达式最长 64 字符")
    @Schema(description = "定时同步 cron（Spring 6 段式，秒 分 时 日 月 周）；为空表示不定时",
            example = "0 0 2 * * ?")
    private String cronExpression;

    @Schema(description = "源侧新用户自动建号", defaultValue = "true")
    private Boolean autoCreateUser;

    @Schema(description = "源侧消失的用户自动停用", defaultValue = "true")
    private Boolean autoDisableUser;

    @Schema(description = "源侧消失的用户自动软删（优先于停用）", defaultValue = "false")
    private Boolean autoDeleteUser;

    @Schema(description = "同步落地的根组织 ID；源用户没有可解析部门时挂在这里")
    private Long targetOrgId;

    @Schema(description = "角色/权限点同步落地的应用 ID；留空表示 IAM 平台自身（app_id = 0）")
    private Long targetAppId;

    @Schema(description = "是否把 IAM 侧变更反向推送到下游系统", defaultValue = "false")
    private Boolean reversePushEnabled;

    @Schema(description = "反向推送配置 JSON，凭据字段同样加密存储")
    private Map<String, Object> reversePushConfig;

    @Size(max = 40, message = "webhookSecret 最长 40 字符")
    @Schema(description = "实时回调验签密钥；回传 ****** 或留空表示不修改。"
        + "加密后写入 VARCHAR(128) 的 webhook_secret 列，密文信封（v1:{算法}:{密钥ID}:{base64}）额外占用约 28 字符，"
        + "因此明文上限为 40 字符")
    private String webhookSecret;

    @Pattern(regexp = "ACTIVE|DISABLED", message = "状态非法")
    @Schema(description = "ACTIVE/DISABLED", defaultValue = "ACTIVE")
    private String status;
}
