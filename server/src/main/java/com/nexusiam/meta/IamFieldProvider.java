package com.nexusiam.meta;

import java.util.List;

/**
 * 一个消费方对 IAM 字段词表的声明。
 *
 * <p>采用 SPI 而非集中式词表的原因：各消费方接受的字段名形式与范围不同，
 * 且该知识的权威来源位于各自模块：同步器接受的名称由
 * {@code FieldMapper.map} 的 switch 决定，SAML 由 {@code SamlAttributeResolver.SUPPORTED_FIELDS}
 * 决定，CSV 导入由 {@code UserService.IMPORT_BASE_COLUMNS} 决定。
 * 集中维护副本会新增第九份可能不一致的词表
 * （项目中已有八份互不一致：SAML 用 phone，CAS 用 mobile，OIDC 用 phone_number，
 * 三者指向同一个 {@code nxi_user.mobile} 列）。</p>
 *
 * <p>因此约定为：<b>provider 必须直接引用消费方自身的常量</b>，
 * 由 {@code MetaCatalogDriftTest} 等测试校验其与实际处理逻辑是否一致。
 * 实现类位于各自模块（sync / sso / identity / auth / template），
 * 由 Spring 收集，{@code meta} 包本身不依赖任何业务模块。</p>
 */
public interface IamFieldProvider {

    /**
     * 消费方标识，与 {@code GET /api/v1/meta/iam-fields?usage=} 的取值一一对应，全局唯一。
     * 重复会在 {@link IamFieldCatalog} 构造时直接启动失败，不会静默覆盖。
     */
    String usage();

    /**
     * 该消费方实际接受的字段清单，顺序即下拉框中的顺序。
     *
     * <p>只能列出填写后确实生效的名称。列出消费方会忽略的名称比不提供下拉框更差：
     * 管理员从看似权威的清单中选择该项后，
     * 保存成功、界面正常，运行时不产生任何效果。</p>
     *
     * @param tenantId 当前租户，用于取本租户的自定义属性；可能为 null（平台级调用）
     */
    List<IamFieldOption> options(Long tenantId);
}
