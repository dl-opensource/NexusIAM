package com.nexusiam.brand.impl;

import com.nexusiam.brand.impl.dto.BrandSaveRequest;
import com.nexusiam.brand.impl.dto.LoginPageSaveRequest;
import com.nexusiam.brand.impl.entity.BrandConfigEntity;
import com.nexusiam.brand.impl.entity.LoginPageConfigEntity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 草稿合并的三态语义：没带 / 覆盖 / 解绑。
 *
 * <p>表单以 null 提交清除操作，而 {@code if (v != null) merged.put(k, v)} 将 null 视为「未提交该键」，
 * 草稿保留旧资产 ID，发布后背景图仍然存在。协议缺少表达清空的取值，
 * 故约定 0 为解绑哨兵，并在此固定该规则。</p>
 *
 * <p>直接调用包内可见的静态方法，不经 {@code saveDraft}：后者需 mock 两张 Mapper、版本服务、
 * 审计与事件，而该逻辑不依赖实例状态，与 {@link BrandSnapshotValidationTest} 一致。</p>
 */
class SnapshotMergeTest {

    private static final Set<String> SLOTS = Set.of("logoLightAssetId");

    // ============================== 合并规则本身 ==============================

    @Test
    @DisplayName("请求里没带的字段保持原值：只改一项的调用方靠这一条")
    void nullValueKeepsBaseValue() {
        Map<String, Object> base = new LinkedHashMap<>();
        base.put("logoLightAssetId", 7L);
        base.put("platformName", "旧名称");

        Map<String, Object> merged = SnapshotMerge.apply(base, Map.of("platformName", "新名称"), SLOTS);

        assertEquals(7L, merged.get("logoLightAssetId"));
        assertEquals("新名称", merged.get("platformName"));
    }

    @Test
    @DisplayName("资源位上的 0 是解绑：把键从快照里删掉，而不是留个 0")
    void zeroOnAssetSlotRemovesTheKey() {
        Map<String, Object> base = new LinkedHashMap<>();
        base.put("logoLightAssetId", 7L);

        Map<String, Object> merged = SnapshotMerge.apply(base, Map.of("logoLightAssetId", 0L), SLOTS);

        assertFalse(merged.containsKey("logoLightAssetId"),
                "留着 0 等于往主表写一个指不到资产的外键值；删除键才是「没有这张图」");
    }

    @Test
    @DisplayName("不在名单里的键遇到 0 就按普通值覆盖：borderRadius=0 是合法取值")
    void zeroOutsideAssetSlotsIsAnOrdinaryValue() {
        Map<String, Object> merged = SnapshotMerge.apply(Map.of(), Map.of("borderRadius", 0), SLOTS);

        assertEquals(0, merged.get("borderRadius"));
    }

    @Test
    @DisplayName("文本字段靠空串清空，走的仍是覆盖那条路")
    void emptyStringClearsText() {
        Map<String, Object> merged = SnapshotMerge.apply(Map.of("slogan", "旧标语"), Map.of("slogan", ""), SLOTS);

        assertEquals("", merged.get("slogan"));
    }

    @Test
    @DisplayName("正常资产 ID 覆盖旧值，且合并只产出新 map、不改动基线")
    void ordinaryIdOverwritesAndBaseStaysIntact() {
        Map<String, Object> base = new LinkedHashMap<>();
        base.put("logoLightAssetId", 7L);

        Map<String, Object> merged = SnapshotMerge.apply(base, Map.of("logoLightAssetId", 42L), SLOTS);

        assertEquals(42L, merged.get("logoLightAssetId"));
        assertEquals(7L, base.get("logoLightAssetId"), "基线快照是上一份草稿，就地改会污染版本历史");
    }

    @Test
    @DisplayName("基线与补丁都容忍 null，返回可变 map")
    void toleratesNullBaseAndPatch() {
        assertTrue(SnapshotMerge.apply(null, null, SLOTS).isEmpty());
        assertEquals("x", SnapshotMerge.apply(Map.of("k", "x"), null, SLOTS).get("k"));
    }

    // ============================== 品牌链路 ==============================

    @Test
    @DisplayName("品牌请求提交 0：草稿里删键，反解出的实体是 null —— 发布时才会真的写 NULL 到主表")
    void brandUnbindLandsOnMainTableColumnAsNull() {
        Map<String, Object> base = new LinkedHashMap<>();
        base.put("logoLightAssetId", 7L);
        base.put("logoDarkAssetId", 8L);
        BrandSaveRequest request = new BrandSaveRequest();
        request.setLogoLightAssetId(0L);

        Map<String, Object> merged = BrandService.mergeRequest(base, request);

        assertFalse(merged.containsKey("logoLightAssetId"));
        assertEquals(8L, merged.get("logoDarkAssetId"), "另外四个资源位没带，必须保持原值");

        BrandConfigEntity entity = newBrandService().fromSnapshot(1L, merged);
        assertNull(entity.getLogoLightAssetId());
        assertEquals(8L, entity.getLogoDarkAssetId());
    }

    @Test
    @DisplayName("changeNote 只进版本说明，不落进快照")
    void changeNoteStaysOutOfSnapshot() {
        BrandSaveRequest request = new BrandSaveRequest();
        request.setPlatformName("NexusIAM");
        request.setChangeNote("换了 Logo");

        Map<String, Object> merged = BrandService.mergeRequest(Map.of(), request);

        assertFalse(merged.containsKey("changeNote"));
        assertEquals("NexusIAM", merged.get("platformName"));
    }

    @Test
    @DisplayName("导入或手改的快照里出现 0，读侧同样按「无」处理")
    void zeroInImportedSnapshotReadsAsUnset() {
        BrandConfigEntity entity = newBrandService().fromSnapshot(1L,
                Map.of("logoLightAssetId", 0L, "faviconAssetId", 0));

        assertNull(entity.getLogoLightAssetId());
        assertNull(entity.getFaviconAssetId());
    }

    // ============================== 登录页链路 ==============================

    @Test
    @DisplayName("登录页分栏图提交 0：草稿删键，实体列也是 null")
    void loginPageUnbindRemovesSplitImage() {
        Map<String, Object> base = new LinkedHashMap<>();
        base.put("splitImageAssetId", 9L);
        base.put("titleText", "登录");
        LoginPageSaveRequest request = new LoginPageSaveRequest();
        request.setPageType("LOGIN");
        request.setSplitImageAssetId(0L);

        Map<String, Object> merged = LoginPageService.mergeRequest(base, request);

        assertFalse(merged.containsKey("splitImageAssetId"));
        assertEquals("登录", merged.get("titleText"), "其余字段没带，保持原值");

        LoginPageConfigEntity entity = newLoginPageService().fromSnapshot(1L, merged);
        assertNull(entity.getSplitImageAssetId());
    }

    @Test
    @DisplayName("登录页快照里残留的 0 不会写进主表")
    void loginPageReadSideNormalizesZero() {
        LoginPageConfigEntity entity = newLoginPageService().fromSnapshot(1L,
                Map.of("pageType", "LOGIN", "splitImageAssetId", 0L));

        assertNull(entity.getSplitImageAssetId());
    }

    /**
     * 这两个 service 的构造参数全是协作对象，而 {@code fromSnapshot}/{@code mergeRequest} 一个都不碰
     * （只用 JsonUtils 与 ThreadLocal 里的当前用户），所以直接传 null 起一个真对象，
     * 比 mock 整套依赖更省事，也更接近纯函数测试。
     */
    private static BrandService newBrandService() {
        return new BrandService(null, null, null, null, null, null, null);
    }

    private static LoginPageService newLoginPageService() {
        return new LoginPageService(null, null, null, null, null, null, null);
    }
}
