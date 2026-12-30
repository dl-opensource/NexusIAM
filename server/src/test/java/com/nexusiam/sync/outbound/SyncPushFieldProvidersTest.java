package com.nexusiam.sync.outbound;

import com.nexusiam.identity.entity.UserAttrSchemaEntity;
import com.nexusiam.identity.service.UserAttributeService;
import com.nexusiam.meta.IamFieldOption;
import com.nexusiam.meta.IamFieldProvider;
import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.connector.ObjectSyncConfig;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 同步器「列映射」里 IAM 那一侧的下拉词表：五类非用户对象 + 用户。
 *
 * <p>这份下拉是管理员唯一的字段来源，所以它出错一次的代价是<b>静默的</b>：</p>
 * <ul>
 *   <li>少一个字段，那一列就永远无法配置；</li>
 *   <li>多一个字段，保存期闸门会拒（管理员至少看得见报错）；</li>
 *   <li>而<b>方向标错</b>后果最严重 —— 映射只配一次、两个方向共用，一个只出站的字段被当成双向的，
 *       管理员照着下拉选了它，出站写对了、入站读不到，界面从头到尾没有任何提示。</li>
 * </ul>
 *
 * <p>所以这里固定的不是「下拉有哪些项」（那由 {@code OutboundFieldsTest} 与词表本身负责），
 * 而是<b>下拉与词表是同一份</b>、以及<b>方向标记恰好落在只被一个方向识别的那些字段上</b>。</p>
 */
class SyncPushFieldProvidersTest {

    private static final String INBOUND_ONLY_PREFIX = "【只用于入站】";

    private static final List<String> FIVE_TYPES = List.of(SyncConstants.OBJECT_ORG,
            SyncConstants.OBJECT_USER_ORG, SyncConstants.OBJECT_ROLE,
            SyncConstants.OBJECT_PERMISSION, SyncConstants.OBJECT_ROLE_PERMISSION);

    private static final Map<String, IamFieldProvider> PROVIDERS = providers();

    private static Map<String, IamFieldProvider> providers() {
        Map<String, IamFieldProvider> map = new LinkedHashMap<>();
        map.put(SyncConstants.OBJECT_ORG, new SyncPushObjectFieldProviders.Org());
        map.put(SyncConstants.OBJECT_USER_ORG, new SyncPushObjectFieldProviders.UserOrg());
        map.put(SyncConstants.OBJECT_ROLE, new SyncPushObjectFieldProviders.Role());
        map.put(SyncConstants.OBJECT_PERMISSION, new SyncPushObjectFieldProviders.Permission());
        map.put(SyncConstants.OBJECT_ROLE_PERMISSION, new SyncPushObjectFieldProviders.RolePermission());
        return Map.copyOf(map);
    }

    // ============================== 五类非用户对象 ==============================

    @Test
    @DisplayName("五个 provider 的 usage 各不相同，下发的字段名与自己那一类的词表完全一致")
    void eachProviderCarriesItsOwnVocabulary() {
        Set<String> usages = new LinkedHashSet<>();
        for (String objectType : FIVE_TYPES) {
            IamFieldProvider provider = PROVIDERS.get(objectType);
            assertTrue(usages.add(provider.usage()),
                    provider.usage() + " 被两个 provider 用了：IamFieldCatalog 会在启动时撞键");

            List<IamFieldOption> options = provider.options(null);
            assertEquals(OutboundFields.namesOf(objectType),
                    options.stream().map(IamFieldOption::name).collect(java.util.stream.Collectors.toSet()),
                    objectType + " 的下拉与保存期闸门（ObjectSyncConfig.vocabularyOf）必须是同一份词表");
            assertEquals(OutboundFields.labelOf(objectType) + "字段", options.get(0).group());
            // 这五类的字段是 IAM 自己的表结构，与租户无关：传不传租户都不得改变清单
            assertEquals(options, provider.options(7L), objectType + " 的下拉不该随租户变化");
        }
    }

    @Test
    @DisplayName("方向标记恰好落在只出站的那几个字段上：多一个少一个都是错的")
    void outboundOnlyFieldsCarryTheDirectionMarker() {
        for (String objectType : FIVE_TYPES) {
            Set<String> expected = OutboundFields.outboundOnlyOf(objectType);
            assertFalse(expected.isEmpty(), objectType + " 应当至少有一个只出站的字段");

            Set<String> marked = new LinkedHashSet<>();
            for (IamFieldOption option : PROVIDERS.get(objectType).options(null)) {
                String hint = option.hint();
                if (hint != null && hint.startsWith(OutboundFields.OUTBOUND_ONLY_PREFIX)) {
                    marked.add(option.name());
                    assertFalse(hint.contains("null"), option.name() + " 的提示语里拼出了一个字面量 null: " + hint);
                    assertTrue(hint.length() > OutboundFields.OUTBOUND_ONLY_PREFIX.length(),
                            option.name() + " 只剩一个光秃秃的标记，管理员看不出这个字段是干什么的");
                } else {
                    assertFalse(hint != null && hint.contains(OutboundFields.OUTBOUND_ONLY_PREFIX),
                            objectType + "." + option.name() + " 把标记写在了提示语中间，不易识别");
                }
            }
            assertEquals(expected, marked, objectType + " 打了标记的字段与只出站名单不一致");
        }
    }

    @Test
    @DisplayName("入站定位字段一个都不带只出站标记：闸门要求映射的列必须真的读得到")
    void inboundLocatorsAreNeverMarkedOutboundOnly() {
        for (String objectType : FIVE_TYPES) {
            Map<String, IamFieldOption> byName = byName(PROVIDERS.get(objectType).options(null));
            for (List<String> group : ObjectSyncConfig.inboundKeyGroupsOf(objectType)) {
                for (String field : group) {
                    IamFieldOption option = byName.get(field);
                    assertNotNull(option, objectType + " 的入站定位字段 " + field + " 不在下拉里");
                    assertFalse(option.hint() != null
                                    && option.hint().startsWith(OutboundFields.OUTBOUND_ONLY_PREFIX),
                            objectType + "." + field + " 是入站定位字段，却被标成只出站");
                }
            }
        }
    }

    // ============================== 用户 ==============================

    @Test
    @DisplayName("用户这一类两个方向都标：id 与 attributes.* 只出站，hireDate 与 lastModified 只入站")
    void theUserProviderMarksBothDirections() {
        Map<String, IamFieldOption> byName = byName(userProvider().options(7L));

        assertTrue(byName.get("id").hint().startsWith(OutboundFields.OUTBOUND_ONLY_PREFIX),
                byName.get("id").hint());
        assertTrue(byName.get("attributes.cost_center").hint()
                        .startsWith(OutboundFields.OUTBOUND_ONLY_PREFIX),
                byName.get("attributes.cost_center").hint());
        assertTrue(byName.get("attributes.cost_center").hint().contains("字段映射"),
                "扩展属性的入站是另一层配置做的，提示语必须把管理员指过去 —— "
                        + "只说「只用于出站」会被读成「扩展属性完全同步不进来」，与事实不符");
        assertTrue(byName.get("hireDate").hint().startsWith(INBOUND_ONLY_PREFIX), byName.get("hireDate").hint());
        assertTrue(byName.get("lastModified").hint().startsWith(INBOUND_ONLY_PREFIX),
                byName.get("lastModified").hint());

        String uuidHint = byName.get("uuid").hint();
        assertNotNull(uuidHint);
        assertFalse(uuidHint.contains("只用于"),
                "uuid 两个方向都认（入站只在新建用户时写一次），标任何一个方向都是错的: " + uuidHint);
    }

    @Test
    @DisplayName("用户下拉就是统一映射的词表，一个不多一个不少")
    void theUserDropdownIsTheUnifiedVocabulary() {
        List<IamFieldOption> options = userProvider().options(null);

        assertEquals(ObjectSyncConfig.vocabularyOf(SyncConstants.OBJECT_USER).size(), options.size(),
                "词表是出站那份并入两个入站专用字段；下拉少一项就等于那个字段永远配不上");
        assertTrue(options.stream().noneMatch(option -> option.name().startsWith("attributes.")),
                "拿不到租户时不列扩展属性：推一个没定义的键过去，目标列会被一路写成 NULL，"
                        + "界面上却看着映射生效了");
    }

    // ============================== 夹具 ==============================

    private static SyncPushFieldProvider userProvider() {
        UserAttributeService attributeService = mock(UserAttributeService.class);
        UserAttrSchemaEntity schema = new UserAttrSchemaEntity();
        schema.setFieldKey("cost_center");
        schema.setFieldLabel("成本中心");
        schema.setFieldType("STRING");
        when(attributeService.activeSchemas(7L)).thenReturn(List.of(schema));
        return new SyncPushFieldProvider(attributeService);
    }

    private static Map<String, IamFieldOption> byName(List<IamFieldOption> options) {
        Map<String, IamFieldOption> map = new LinkedHashMap<>();
        for (IamFieldOption option : options) {
            map.put(option.name(), option);
        }
        return map;
    }
}
