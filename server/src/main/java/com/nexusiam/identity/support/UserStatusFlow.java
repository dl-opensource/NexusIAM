package com.nexusiam.identity.support;

import java.util.Map;
import java.util.Set;

/**
 * 用户生命周期状态机。PENDING_ACTIVATION → ACTIVE → SUSPENDED → OFFBOARDED → 软删除，
 * LOCKED 由登录失败锁定触发，可解锁回 ACTIVE。
 */
public final class UserStatusFlow {

    public static final String PENDING_ACTIVATION = "PENDING_ACTIVATION";
    public static final String ACTIVE = "ACTIVE";
    public static final String SUSPENDED = "SUSPENDED";
    public static final String OFFBOARDED = "OFFBOARDED";
    public static final String LOCKED = "LOCKED";

    private static final Map<String, Set<String>> TRANSITIONS = Map.of(
            PENDING_ACTIVATION, Set.of(ACTIVE, SUSPENDED, OFFBOARDED),
            ACTIVE, Set.of(SUSPENDED, LOCKED, OFFBOARDED),
            SUSPENDED, Set.of(ACTIVE, OFFBOARDED),
            LOCKED, Set.of(ACTIVE, SUSPENDED),
            OFFBOARDED, Set.of()
    );

    private UserStatusFlow() {
    }

    public static boolean isValid(String status) {
        return status != null && TRANSITIONS.containsKey(status);
    }

    public static boolean canTransit(String from, String to) {
        if (from == null || to == null) {
            return false;
        }
        if (from.equals(to)) {
            return true;
        }
        Set<String> allowed = TRANSITIONS.get(from);
        return allowed != null && allowed.contains(to);
    }

    public static Set<String> allowedTargets(String from) {
        return TRANSITIONS.getOrDefault(from, Set.of());
    }
}
