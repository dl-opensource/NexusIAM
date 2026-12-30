package com.nexusiam.session.impl;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * 并发会话限制决策。纯计算，不依赖 Spring 与数据库，便于单元测试。
 */
public final class ConcurrencyPolicy {

    public static final String STRATEGY_KICK_OLDEST = "KICK_OLDEST";
    public static final String STRATEGY_REJECT_NEW = "REJECT_NEW";
    public static final String STRATEGY_KICK_NEWEST = "KICK_NEWEST";

    private ConcurrencyPolicy() {
    }

    @Data
    @Builder
    public static class Candidate {
        private String sessionId;
        private LocalDateTime lastAccessAt;
        private LocalDateTime loginAt;
        /** 当前请求的新会话 ID；KICK_NEWEST 策略下该会话被终止 */
        private boolean incoming;
    }

    @Data
    @Builder
    public static class Decision {
        /** 是否接受本次登录 */
        private boolean acceptNew;
        /** 需要终止的会话 ID */
        private List<String> kickSessionIds;
        private String strategy;
        private String reason;
        private int activeCount;
        private int maxConcurrent;
    }

    /**
     * @param active   该用户当前活跃会话（不含新会话）
     * @param newId    新会话 ID
     * @param max      最大并发数，&lt;=0 表示不限
     * @param strategy KICK_OLDEST / REJECT_NEW / KICK_NEWEST
     */
    public static Decision decide(List<Candidate> active, String newId, int max, String strategy) {
        String normalized = normalize(strategy);
        List<Candidate> current = active == null ? new ArrayList<>() : new ArrayList<>(active);
        if (max <= 0 || current.size() < max) {
            return Decision.builder()
                    .acceptNew(true)
                    .kickSessionIds(new ArrayList<>())
                    .strategy(normalized)
                    .reason(max <= 0 ? "未配置并发上限" : "并发会话数未达上限")
                    .activeCount(current.size())
                    .maxConcurrent(max)
                    .build();
        }
        return switch (normalized) {
            case STRATEGY_REJECT_NEW -> Decision.builder()
                    .acceptNew(false)
                    .kickSessionIds(new ArrayList<>())
                    .strategy(normalized)
                    .reason(String.format("该账号已有 %d 个活跃会话，达到并发上限 %d，本次登录被拒绝",
                            current.size(), max))
                    .activeCount(current.size())
                    .maxConcurrent(max)
                    .build();
            case STRATEGY_KICK_NEWEST -> {
                // 保留最旧的 max-1 个会话，终止其余较新的会话，并接受新会话
                List<Candidate> sorted = sortByOldestFirst(current);
                List<String> kick = new ArrayList<>();
                for (int i = max - 1; i < sorted.size(); i++) {
                    kick.add(sorted.get(i).getSessionId());
                }
                yield Decision.builder()
                        .acceptNew(true)
                        .kickSessionIds(kick)
                        .strategy(normalized)
                        .reason(String.format("并发会话数达到上限 %d，按 KICK_NEWEST 保留最早的会话，踢出 %d 个较新会话",
                                max, kick.size()))
                        .activeCount(current.size())
                        .maxConcurrent(max)
                        .build();
            }
            default -> {
                // KICK_OLDEST：终止最早登录或最久未访问的会话，为新会话释放并发名额
                List<Candidate> sorted = sortByOldestFirst(current);
                int overflow = current.size() - max + 1;
                List<String> kick = new ArrayList<>();
                for (int i = 0; i < overflow && i < sorted.size(); i++) {
                    kick.add(sorted.get(i).getSessionId());
                }
                yield Decision.builder()
                        .acceptNew(true)
                        .kickSessionIds(kick)
                        .strategy(normalized)
                        .reason(String.format("并发会话数达到上限 %d，按 KICK_OLDEST 踢出最早的 %d 个会话",
                                max, kick.size()))
                        .activeCount(current.size())
                        .maxConcurrent(max)
                        .build();
            }
        };
    }

    private static List<Candidate> sortByOldestFirst(List<Candidate> source) {
        List<Candidate> sorted = new ArrayList<>(source);
        sorted.sort(Comparator
                .comparing((Candidate c) -> c.getLastAccessAt() == null ? c.getLoginAt() : c.getLastAccessAt(),
                        Comparator.nullsFirst(Comparator.naturalOrder()))
                .thenComparing(Candidate::getLoginAt, Comparator.nullsFirst(Comparator.naturalOrder()))
                .thenComparing(Candidate::getSessionId, Comparator.nullsFirst(Comparator.naturalOrder())));
        return sorted;
    }

    public static String normalize(String strategy) {
        if (strategy == null || strategy.isBlank()) {
            return STRATEGY_KICK_OLDEST;
        }
        String value = strategy.trim().toUpperCase();
        return switch (value) {
            case STRATEGY_REJECT_NEW, STRATEGY_KICK_NEWEST -> value;
            default -> STRATEGY_KICK_OLDEST;
        };
    }
}
