package com.nexusiam.sync.connector;

import com.nexusiam.sync.SyncConstants;
import com.nexusiam.sync.outbound.OutboundObject;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 连接器契约里与「数据分类」和「组织出站推送」相关的两块纯逻辑。
 *
 * <p>{@link IdentitySourceConnector#supportedDataTypes(SourceConfig)} 的默认实现是能力位的投影，
 * 界面禁选读它；{@link HttpConnectorSupport#pushOrgsInTreeOrder} 是钉钉/飞书/企微共用的推送编排，
 * 两者都不涉及网络与数据库，适合直接断言固定。</p>
 */
class DataTypeConnectorContractTest {

    // ============================== supportedDataTypes 默认投影 ==============================

    @Test
    @DisplayName("能力位 → 分类：full 出 USER，org 出 ORG+USER_ORG，authorization 出三类授权")
    void defaultProjectionMapsCapabilities() {
        Set<String> types = new FakeConnector(
                new ConnectorCapabilities(true, true, true, true, false, false, false))
                .supportedDataTypes(null);

        assertEquals(Set.of(SyncConstants.OBJECT_USER, SyncConstants.OBJECT_ORG, SyncConstants.OBJECT_USER_ORG,
                SyncConstants.OBJECT_ROLE, SyncConstants.OBJECT_PERMISSION, SyncConstants.OBJECT_ROLE_PERMISSION), types);
    }

    @Test
    @DisplayName("只 org=true：仅组织与用户组织关系，没有用户也没有授权")
    void orgOnlyProjection() {
        Set<String> types = new FakeConnector(
                new ConnectorCapabilities(false, false, true, false, false, false, false))
                .supportedDataTypes(null);

        assertEquals(Set.of(SyncConstants.OBJECT_ORG, SyncConstants.OBJECT_USER_ORG), types);
        assertFalse(types.contains(SyncConstants.OBJECT_USER));
        assertFalse(types.contains(SyncConstants.OBJECT_ROLE));
    }

    // ============================== pushOrgsInTreeOrder 编排 ==============================

    @Test
    @DisplayName("按 level 父先子后下发，但失败键仍是原始下标；同批新建父的 id 传给了子")
    void pushesParentsFirstAndReportsFailureByOriginalIndex() {
        List<OutboundObject> objects = List.of(
                // 原始下标 0：level=2 的子部门，父 code=root
                org("child", 2, "root"),
                // 原始下标 1：level=1 的根部门
                org("root", 1, null),
                // 原始下标 2：level=3 的孙部门，父 code=child
                org("grand", 3, "child"));

        List<String> pushOrder = new ArrayList<>();
        // 记录每条下发时能否在自己的父 code 上查到已落地 id
        Map<String, String> parentSeenAtPush = new LinkedHashMap<>();

        Map<Integer, String> failures = new ProbePusher(pushOrder, parentSeenAtPush)
                .push(objects);

        // 下发顺序必须按层级：root(1) → child(2) → grand(3)
        assertEquals(List.of("root", "child", "grand"), pushOrder);
        assertTrue(failures.isEmpty(), "父都在同批次先行落地，不应有失败：" + failures);
        // child 下发时应已看到 root 的 id；grand 下发时应已看到 child 的 id
        assertEquals("dept-root", parentSeenAtPush.get("child"));
        assertEquals("dept-child", parentSeenAtPush.get("grand"));
    }

    @Test
    @DisplayName("解析不出父部门的那一条按原始下标记失败，而不是错挂到根")
    void unresolvedParentFailsAtOriginalIndexNotMisattached() {
        List<OutboundObject> objects = List.of(
                org("orphan", 1, "missing-parent"));

        Map<Integer, String> failures = new ProbePusher(new ArrayList<>(), new LinkedHashMap<>())
                .push(objects);

        assertTrue(failures.containsKey(0));
        assertTrue(failures.get(0).contains("父部门"));
    }

    // ============================== 夹具 ==============================

    private static OutboundObject org(String code, int level, String parentCode) {
        Map<String, Object> values = new LinkedHashMap<>();
        values.put("code", code);
        values.put("level", level);
        if (parentCode != null) {
            values.put("parentCode", parentCode);
        }
        return new OutboundObject(SyncConstants.OBJECT_ORG, values);
    }

    /** 复刻真实连接器的父解析：parentCode 命中 createdIds 才算挂对，否则判失败。 */
    private static final class ProbePusher extends HttpConnectorSupport {
        private final List<String> pushOrder;
        private final Map<String, String> parentSeenAtPush;

        ProbePusher(List<String> pushOrder, Map<String, String> parentSeenAtPush) {
            this.pushOrder = pushOrder;
            this.parentSeenAtPush = parentSeenAtPush;
        }

        Map<Integer, String> push(List<OutboundObject> objects) {
            return pushOrgsInTreeOrder(objects, (org, createdIds) -> {
                String code = String.valueOf(org.value("code"));
                pushOrder.add(code);
                Object parentCode = org.value("parentCode");
                if (parentCode == null) {
                    return "dept-" + code; // 根部门，直接建
                }
                String parentId = createdIds.get(String.valueOf(parentCode));
                if (parentId == null) {
                    throw ConnectorException.record("解析不到父部门: " + parentCode, null);
                }
                parentSeenAtPush.put(code, parentId);
                return "dept-" + code;
            });
        }

        @Override
        public String type() {
            return "PROBE";
        }

        @Override
        public ConnectorCapabilities capabilities() {
            return new ConnectorCapabilities(true, false, true, false, true, false, false);
        }

        @Override
        public void testConnection(SourceConfig cfg) {
            throw new UnsupportedOperationException();
        }

        @Override
        public PullResult pullFull(SourceConfig cfg, PullCursor cursor) {
            throw new UnsupportedOperationException();
        }

        @Override
        public PullResult pullIncremental(SourceConfig cfg, Instant since, PullCursor cursor) {
            throw new UnsupportedOperationException();
        }
    }

    private static final class FakeConnector extends HttpConnectorSupport {
        private final ConnectorCapabilities caps;

        FakeConnector(ConnectorCapabilities caps) {
            this.caps = caps;
        }

        @Override
        public String type() {
            return "FAKE";
        }

        @Override
        public ConnectorCapabilities capabilities() {
            return caps;
        }

        @Override
        public void testConnection(SourceConfig cfg) {
            throw new UnsupportedOperationException();
        }

        @Override
        public PullResult pullFull(SourceConfig cfg, PullCursor cursor) {
            throw new UnsupportedOperationException();
        }

        @Override
        public PullResult pullIncremental(SourceConfig cfg, Instant since, PullCursor cursor) {
            throw new UnsupportedOperationException();
        }
    }
}
