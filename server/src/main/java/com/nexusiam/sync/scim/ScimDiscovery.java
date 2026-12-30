package com.nexusiam.sync.scim;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * SCIM 服务发现文档（RFC 7644 §4）：{@code /Schemas}、{@code /ResourceTypes}、
 * {@code /ServiceProviderConfig}。
 *
 * <p>Schema 与 ResourceType 既有集合形态也有单条形态：集合响应里每条记录都带
 * {@code meta.location}（{@code /Schemas/<id>}、{@code /ResourceTypes/<name>}），
 * 客户端会照着这个链接回来取单条，所以两种形态必须由同一份构件产出，
 * 否则广告出去的地址就是 404。</p>
 *
 * <p>这三份文档描述的是本服务端的静态能力，与租户无关，因此做成无状态工具类直接产出报文，
 * 不查库、不建 Bean。Schema 里声明的可写属性必须与 {@link ScimAttributeIndex} /
 * {@link ScimUserRenderer} 实际支持的落点一致，否则客户端会按声明下发无法持久化的字段。</p>
 *
 * <p>{@code bulk} 一段的两个数字必须与 {@link ScimBulkService} 实际拒绝的阈值同源（都取
 * {@link ScimConstants} 里的常量）：广告值大于实现会让客户端下发被整批 413 拒绝的报文，
 * 小于实现则低报能力。两者都会让接入方按错误的契约构造报文。</p>
 */
final class ScimDiscovery {

    private static final String SCHEMA_URI = "urn:ietf:params:scim:schemas:core:2.0:Schema";
    private static final String RESOURCE_TYPE_URI = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
    private static final String SP_CONFIG_URI = "urn:ietf:params:scim:api:messages:2.0:ServiceProviderConfig";

    private ScimDiscovery() {
    }

    // ============================== ServiceProviderConfig ==============================

    static Map<String, Object> serviceProviderConfig() {
        Map<String, Object> config = new LinkedHashMap<>();
        config.put("schemas", List.of(SP_CONFIG_URI));
        config.put("documentationUri", "https://datatracker.ietf.org/doc/html/rfc7644");
        config.put("patch", capability(true));
        // 阈值与 ScimBulkService 的拒绝条件共用同一组常量，不在这里另写一份数字
        Map<String, Object> bulk = capability(true);
        bulk.put("maxOperations", ScimConstants.MAX_BULK_OPERATIONS);
        bulk.put("maxPayloadSize", ScimConstants.MAX_BULK_PAYLOAD_BYTES);
        config.put("bulk", bulk);
        Map<String, Object> filter = capability(true);
        filter.put("maxResults", ScimConstants.MAX_PAGE_SIZE);
        config.put("filter", filter);
        config.put("changePassword", capability(true));
        config.put("sort", capability(true));
        config.put("etag", capability(false));

        List<Object> schemes = new ArrayList<>();
        schemes.add(authScheme("oauthbearertoken", "Bearer Token",
                "Present a machine bearer token in the Authorization header.", true));
        schemes.add(authScheme("oauthbearertoken", "X-Api-Key",
                "Present a machine API key in the X-Api-Key header.", false));
        config.put("authenticationSchemes", schemes);

        config.put("meta", meta("ServiceProviderConfig", ScimConstants.BASE_PATH + "/ServiceProviderConfig"));
        return config;
    }

    private static Map<String, Object> capability(boolean supported) {
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("supported", supported);
        return node;
    }

    private static Map<String, Object> authScheme(String type, String name, String description, boolean primary) {
        Map<String, Object> scheme = new LinkedHashMap<>();
        scheme.put("type", type);
        scheme.put("name", name);
        scheme.put("description", description);
        scheme.put("specUri", "https://datatracker.ietf.org/doc/html/rfc6750");
        scheme.put("primary", primary);
        return scheme;
    }

    // ============================== ResourceTypes ==============================

    static Map<String, Object> resourceTypes() {
        return listResponse(resourceTypeList());
    }

    /**
     * 单个 ResourceType（RFC 7644 §4.3）。
     *
     * <p>{@code /ResourceTypes} 列表里每条记录的 {@code meta.location} 都指向
     * {@code /ResourceTypes/<name>}，客户端会照着这个链接来取单条；这里必须能取到，
     * 否则广告出去的地址就是 404。</p>
     *
     * <p>匹配顺序：{@code id} 精确 → {@code id} 忽略大小写 → {@code name} 忽略大小写。
     * 规范只要求按 {@code id} 取，但确实有客户端用短名（{@code User}）来请求，
     * 两者在本服务里恰好同值，宽容一次不会造成歧义。</p>
     */
    static Map<String, Object> resourceType(String id) {
        return findByIdOrName(resourceTypeList(), id);
    }

    private static List<Object> resourceTypeList() {
        List<Object> resources = new ArrayList<>();
        resources.add(resourceType(ScimConstants.RESOURCE_TYPE_USER, "User Account",
                ScimConstants.SCHEMA_CORE_USER, ScimConstants.BASE_PATH + "/Users",
                List.of(schemaExtension(ScimConstants.SCHEMA_ENTERPRISE_USER, true),
                        schemaExtension(ScimConstants.SCHEMA_NEXUSIAM_USER, false))));
        resources.add(resourceType(ScimConstants.RESOURCE_TYPE_GROUP, "Group",
                ScimConstants.SCHEMA_CORE_GROUP, ScimConstants.BASE_PATH + "/Groups", List.of()));
        return resources;
    }

    private static Map<String, Object> resourceType(String name, String description, String schema,
                                                    String endpoint, List<Object> extensions) {
        Map<String, Object> type = new LinkedHashMap<>();
        type.put("schemas", List.of(RESOURCE_TYPE_URI));
        type.put("id", name);
        type.put("name", name);
        type.put("description", description);
        type.put("endpoint", endpoint);
        type.put("schema", schema);
        if (!extensions.isEmpty()) {
            type.put("schemaExtensions", extensions);
        }
        type.put("meta", meta("ResourceType", ScimConstants.BASE_PATH + "/ResourceTypes/" + name));
        return type;
    }

    private static Map<String, Object> schemaExtension(String schema, boolean required) {
        Map<String, Object> extension = new LinkedHashMap<>();
        extension.put("schema", schema);
        extension.put("required", required);
        return extension;
    }

    // ============================== Schemas ==============================

    static Map<String, Object> schemas() {
        return listResponse(schemaList());
    }

    /**
     * 单个 Schema（RFC 7644 §4.2）。{@code /Schemas} 列表里每条记录的 {@code meta.location}
     * 指向 {@code /Schemas/<id>}，其中 {@code id} 是含冒号的 URN，客户端会照着这个链接来取单条。
     * 除 {@code id} 精确匹配外，也接受 URN 的大小写差异与短名（如 {@code User}）。
     */
    static Map<String, Object> schema(String id) {
        return findByIdOrName(schemaList(), id);
    }

    /** 按 {@code id} 精确 → {@code id} 忽略大小写 → {@code name} 忽略大小写 依次匹配，取不到返回 null。 */
    private static Map<String, Object> findByIdOrName(List<Object> resources, String wanted) {
        if (wanted == null || wanted.isBlank()) {
            return null;
        }
        String target = wanted.trim();
        for (Object resource : resources) {
            if (target.equals(ScimGuard.asString(asResource(resource).get("id")))) {
                return asResource(resource);
            }
        }
        for (Object resource : resources) {
            Map<String, Object> node = asResource(resource);
            if (target.equalsIgnoreCase(ScimGuard.asString(node.get("id")))
                    || target.equalsIgnoreCase(ScimGuard.asString(node.get("name")))) {
                return node;
            }
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asResource(Object resource) {
        return (Map<String, Object>) resource;
    }

    private static List<Object> schemaList() {
        List<Object> resources = new ArrayList<>();
        resources.add(userSchema());
        resources.add(enterpriseUserSchema());
        resources.add(nexusiamUserSchema());
        resources.add(groupSchema());
        return resources;
    }

    private static Map<String, Object> userSchema() {
        List<Object> attributes = new ArrayList<>();
        attributes.add(attr("userName", "string", false, "readWrite", "default", true, "server",
                "Unique identifier for the User, typically used by the user to authenticate.", null));
        attributes.add(attr("name", "complex", false, "readWrite", "default", false, "none",
                "The components of the user's real name.", List.of(
                        sub("formatted", "string", "readWrite", "The full name, including all middle names, prefixes and suffixes."),
                        sub("familyName", "string", "readWrite", "The family name of the User."),
                        sub("givenName", "string", "readWrite", "The given name of the User."),
                        sub("middleName", "string", "readWrite", "The middle name(s) of the User."),
                        sub("honorificPrefix", "string", "readWrite", "The honorific prefix(e.g. Title)."),
                        sub("honorificSuffix", "string", "readWrite", "The honorific suffix(e.g. suffix)."))));
        attributes.add(attr("displayName", "string", false, "readWrite", "default", false, "none",
                "The name of the User, suitable for display to end-users.", null));
        attributes.add(attr("nickname", "string", false, "readWrite", "default", false, "none",
                "The casual way to address the user in real life.", null));
        attributes.add(attr("profileUrl", "string", false, "readWrite", "default", false, "none",
                "A fully qualified URL pointing to a page representing the User's online profile.", null));
        attributes.add(attr("title", "string", false, "readWrite", "default", false, "none",
                "The user's title, such as \"Vice President\".", null));
        attributes.add(attr("userType", "string", false, "readWrite", "default", false, "none",
                "Used to identify the relationship between the organization and the user.", null));
        attributes.add(attr("preferredLanguage", "string", false, "readWrite", "default", false, "none",
                "Indicates the User's preferred written or spoken language.", null));
        attributes.add(attr("locale", "string", false, "readWrite", "default", false, "none",
                "Used to indicate the User's default location.", null));
        attributes.add(attr("timezone", "string", false, "readWrite", "default", false, "none",
                "The User's time zone in the \"Olson\" time zone database format.", null));
        attributes.add(attr("active", "boolean", false, "readWrite", "default", false, "none",
                "A Boolean value indicating the User's administrative status.", null));
        attributes.add(attr("password", "string", false, "writeOnly", "never", false, "none",
                "The User's cleartext password. This attribute is intended to be used as a means to specify an initial password.", null));
        attributes.add(multiValuedContact("emails", "Email addresses for the user."));
        attributes.add(multiValuedContact("phoneNumbers", "Phone numbers for the user."));
        attributes.add(multiValuedContact("ims", "Instant messaging addresses for the user."));
        attributes.add(multiValued("photos", "URLs of photos of the User.", List.of(
                sub("value", "reference", "readWrite", "URL of a photo of the User."),
                sub("display", "string", "readWrite", "A human-readable name, primarily used for display purposes."),
                sub("type", "string", "readWrite", "A label indicating the attribute's function, e.g. 'photo' or 'thumbnail'."),
                sub("primary", "boolean", "readWrite", "A Boolean value indicating the 'primary' or preferred attribute value."))));
        attributes.add(multiValued("addresses", "A physical mailing address for this User.", List.of(
                sub("formatted", "string", "readWrite", "The full mailing address, formatted for presentation or use with a mailing label."),
                sub("streetAddress", "string", "readWrite", "The full street address component."),
                sub("locality", "string", "readWrite", "The city or locality component."),
                sub("region", "string", "readWrite", "The state or region component."),
                sub("postalCode", "string", "readWrite", "The zip code or postal code component."),
                sub("country", "string", "readWrite", "The country name component."),
                sub("type", "string", "readWrite", "A label indicating the attribute's function, e.g. 'work' or 'home'."),
                sub("primary", "boolean", "readWrite", "A Boolean value indicating the 'primary' or preferred attribute value."))));
        attributes.add(multiValued("groups", "A list of groups to which the user belongs, either through explicit membership or nested groups.", List.of(
                sub("value", "string", "readOnly", "The identifier of the User's group."),
                sub("$ref", "reference", "readOnly", "The URI of the corresponding 'Group' resource."),
                sub("display", "string", "readOnly", "A human-readable name, primarily used for display purposes."),
                sub("type", "string", "readOnly", "A label indicating the attribute's function, e.g. 'direct' or 'indirect'."))));
        attributes.add(multiValued("entitlements", "A list of entitlements for the User.", List.of(
                sub("value", "string", "readWrite", "The value of an entitlement."),
                sub("display", "string", "readWrite", "A human-readable name, primarily used for display purposes."),
                sub("type", "string", "readWrite", "A label indicating the attribute's function."),
                sub("primary", "boolean", "readWrite", "A Boolean value indicating the 'primary' or preferred attribute value."))));
        attributes.add(multiValued("roles", "A list of roles for the User.", List.of(
                sub("value", "string", "readWrite", "The value of a role."),
                sub("display", "string", "readWrite", "A human-readable name, primarily used for display purposes."),
                sub("type", "string", "readWrite", "A label indicating the attribute's function."),
                sub("primary", "boolean", "readWrite", "A Boolean value indicating the 'primary' or preferred attribute value."))));
        attributes.add(multiValued("x509Certificates", "A list of certificates issued to the User.", List.of(
                sub("value", "binary", "readWrite", "The value of an X.509 certificate."),
                sub("display", "string", "readWrite", "A human-readable name, primarily used for display purposes."),
                sub("type", "string", "readWrite", "A label indicating the attribute's function."),
                sub("primary", "boolean", "readWrite", "A Boolean value indicating the 'primary' or preferred attribute value."))));
        attributes.add(attr("externalId", "string", false, "readWrite", "default", false, "none",
                "A String that is an identifier for the resource as defined by the provisioning client.", null));
        return schemaResource(ScimConstants.SCHEMA_CORE_USER, "User", "User Account", attributes);
    }

    private static Map<String, Object> enterpriseUserSchema() {
        List<Object> attributes = new ArrayList<>();
        attributes.add(attr("employeeNumber", "string", false, "readWrite", "default", false, "none",
                "Numeric or alphanumeric identifier assigned to a person, typically based on order of hire or association.", null));
        attributes.add(attr("costCenter", "string", false, "readWrite", "default", false, "none",
                "Identifies the name of a cost center.", null));
        attributes.add(attr("organization", "string", false, "readWrite", "default", false, "none",
                "Identifies the name of an organization.", null));
        attributes.add(attr("division", "string", false, "readWrite", "default", false, "none",
                "Identifies the name of a division.", null));
        attributes.add(attr("department", "string", false, "readWrite", "default", false, "none",
                "Identifies the name of a department.", null));
        attributes.add(attr("manager", "complex", false, "readWrite", "default", false, "none",
                "The User's manager. A complex type that optionally allows service providers to represent organizational relationships.", List.of(
                        sub("value", "string", "readWrite", "The id of the SCIM resource representing the User's manager."),
                        sub("$ref", "reference", "readWrite", "The URI of the SCIM resource representing the User's manager."),
                        sub("displayName", "string", "readOnly", "The displayName of the User's manager."))));
        return schemaResource(ScimConstants.SCHEMA_ENTERPRISE_USER, "EnterpriseUser", "Enterprise User Extension", attributes);
    }

    private static Map<String, Object> nexusiamUserSchema() {
        List<Object> attributes = new ArrayList<>();
        attributes.add(multiValued("orgIds", "Organizational units the user belongs to within NexusIAM.", List.of(
                sub("value", "string", "readWrite", "The id of the Org resource."),
                sub("$ref", "reference", "readOnly", "The URI of the Org resource."),
                sub("display", "string", "readOnly", "The name of the Org."),
                sub("primary", "boolean", "readWrite", "Whether this is the user's primary organization."))));
        attributes.add(attr("hireDate", "dateTime", false, "readWrite", "default", false, "none",
                "The date the user was hired, in ISO-8601 date format.", null));
        attributes.add(attr("remark", "string", false, "readWrite", "default", false, "none",
                "A free-form remark stored by NexusIAM.", null));
        return schemaResource(ScimConstants.SCHEMA_NEXUSIAM_USER, "NexusIAM User", "NexusIAM User Extension", attributes);
    }

    private static Map<String, Object> groupSchema() {
        List<Object> attributes = new ArrayList<>();
        attributes.add(attr("displayName", "string", false, "readWrite", "default", true, "none",
                "A human-readable name for the Group. REQUIRED.", null));
        attributes.add(attr("externalId", "string", false, "readWrite", "default", false, "server",
                "A String that is an identifier for the resource as defined by the provisioning client.", null));
        attributes.add(multiValued("members", "A list of members of the Group.", List.of(
                sub("value", "string", "readWrite", "Identifier of the member of this Group."),
                sub("$ref", "reference", "readWrite", "The URI corresponding to a SCIM resource that is a member of this Group."),
                sub("type", "string", "immutable", "A label indicating the type of resource, e.g. 'User' or 'Group'."),
                sub("display", "string", "readOnly", "A human-readable name, primarily used for display purposes."))));
        return schemaResource(ScimConstants.SCHEMA_CORE_GROUP, "Group", "Group", attributes);
    }

    // ============================== Schema 构件 ==============================

    private static Map<String, Object> schemaResource(String id, String name, String description,
                                                      List<Object> attributes) {
        Map<String, Object> schema = new LinkedHashMap<>();
        schema.put("schemas", List.of(SCHEMA_URI));
        schema.put("id", id);
        schema.put("name", name);
        schema.put("description", description);
        schema.put("attributes", attributes);
        schema.put("meta", meta("Schema", ScimConstants.BASE_PATH + "/Schemas/" + id));
        return schema;
    }

    private static Map<String, Object> attr(String name, String type, boolean multiValued, String mutability,
                                            String returned, boolean required, String uniqueness,
                                            String description, List<Object> subAttributes) {
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("name", name);
        node.put("type", type);
        node.put("multiValued", multiValued);
        node.put("description", description);
        node.put("required", required);
        if (subAttributes != null && !subAttributes.isEmpty()) {
            node.put("subAttributes", subAttributes);
        }
        node.put("caseExact", false);
        node.put("mutability", mutability);
        node.put("returned", returned);
        node.put("uniqueness", uniqueness);
        return node;
    }

    private static Map<String, Object> sub(String name, String type, String mutability, String description) {
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("name", name);
        node.put("type", type);
        node.put("multiValued", false);
        node.put("description", description);
        node.put("required", false);
        node.put("caseExact", false);
        node.put("mutability", mutability);
        node.put("returned", "default");
        node.put("uniqueness", "none");
        return node;
    }

    private static Map<String, Object> multiValued(String name, String description, List<Object> subAttributes) {
        return attr(name, "complex", true, "readWrite", "default", false, "none", description, subAttributes);
    }

    private static Map<String, Object> multiValuedContact(String name, String description) {
        return multiValued(name, description, List.of(
                sub("value", "string", "readWrite", "The attribute's significant value."),
                sub("display", "string", "readWrite", "A human-readable name, primarily used for display purposes."),
                sub("type", "string", "readWrite", "A label indicating the attribute's function, e.g. 'work' or 'home'."),
                sub("primary", "boolean", "readWrite", "A Boolean value indicating the 'primary' or preferred attribute value.")));
    }

    // ============================== ListResponse 包装 ==============================

    private static Map<String, Object> listResponse(List<Object> resources) {
        Map<String, Object> list = new LinkedHashMap<>();
        list.put("schemas", List.of(ScimConstants.MSG_LIST_RESPONSE));
        list.put("totalResults", resources.size());
        list.put("startIndex", 1);
        list.put("itemsPerPage", resources.size());
        list.put("Resources", resources);
        return list;
    }

    private static Map<String, Object> meta(String resourceType, String location) {
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("resourceType", resourceType);
        meta.put("location", location);
        return meta;
    }
}
