package com.nexusiam.policy.service;

import lombok.Data;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * 按行的简单 diff（LCS 最长公共子序列），用于策略版本对比。
 *
 * <p>手写实现，不引入任何第三方 diff 依赖。策略正文通常只有几十行，
 * O(n·m) 足够；超过 {@link #MAX_LINES} 行时退化为逐行对齐比较，避免内存耗尽。</p>
 */
public final class LineDiff {

    private static final int MAX_LINES = 2000;

    private LineDiff() {
    }

    @Data
    public static class Result {
        private String text;
        private int added;
        private int removed;
        private int unchanged;
        private boolean changed;
        private List<String> summary = new ArrayList<>();
    }

    public static Result diff(String before, String after) {
        List<String> left = lines(before);
        List<String> right = lines(after);
        Result result = new Result();
        StringBuilder sb = new StringBuilder();

        if (left.size() > MAX_LINES || right.size() > MAX_LINES) {
            naiveDiff(left, right, sb, result);
        } else {
            lcsDiff(left, right, sb, result);
        }
        result.setText(sb.toString());
        result.setChanged(result.getAdded() > 0 || result.getRemoved() > 0);
        if (!result.isChanged()) {
            result.getSummary().add("两个版本内容完全一致");
        }
        return result;
    }

    private static void lcsDiff(List<String> left, List<String> right, StringBuilder sb, Result result) {
        int n = left.size();
        int m = right.size();
        int[][] table = new int[n + 1][m + 1];
        for (int i = n - 1; i >= 0; i--) {
            for (int j = m - 1; j >= 0; j--) {
                table[i][j] = left.get(i).equals(right.get(j))
                        ? table[i + 1][j + 1] + 1
                        : Math.max(table[i + 1][j], table[i][j + 1]);
            }
        }
        int i = 0;
        int j = 0;
        List<String> removedLines = new ArrayList<>();
        List<String> addedLines = new ArrayList<>();
        while (i < n && j < m) {
            if (left.get(i).equals(right.get(j))) {
                sb.append("  ").append(left.get(i)).append('\n');
                result.setUnchanged(result.getUnchanged() + 1);
                i++;
                j++;
            } else if (table[i + 1][j] >= table[i][j + 1]) {
                sb.append("- ").append(left.get(i)).append('\n');
                removedLines.add(left.get(i).trim());
                result.setRemoved(result.getRemoved() + 1);
                i++;
            } else {
                sb.append("+ ").append(right.get(j)).append('\n');
                addedLines.add(right.get(j).trim());
                result.setAdded(result.getAdded() + 1);
                j++;
            }
        }
        while (i < n) {
            sb.append("- ").append(left.get(i)).append('\n');
            removedLines.add(left.get(i).trim());
            result.setRemoved(result.getRemoved() + 1);
            i++;
        }
        while (j < m) {
            sb.append("+ ").append(right.get(j)).append('\n');
            addedLines.add(right.get(j).trim());
            result.setAdded(result.getAdded() + 1);
            j++;
        }
        summarize(removedLines, addedLines, result);
    }

    private static void naiveDiff(List<String> left, List<String> right, StringBuilder sb, Result result) {
        int max = Math.max(left.size(), right.size());
        for (int i = 0; i < max; i++) {
            String l = i < left.size() ? left.get(i) : null;
            String r = i < right.size() ? right.get(i) : null;
            if (l != null && l.equals(r)) {
                result.setUnchanged(result.getUnchanged() + 1);
                continue;
            }
            if (l != null) {
                sb.append("- ").append(l).append('\n');
                result.setRemoved(result.getRemoved() + 1);
            }
            if (r != null) {
                sb.append("+ ").append(r).append('\n');
                result.setAdded(result.getAdded() + 1);
            }
        }
        result.getSummary().add("文本超过 " + MAX_LINES + " 行，已退化为逐行对齐比较");
    }

    /** 从变更行里提取策略要素级别的要点，前端可直接展示。 */
    private static void summarize(List<String> removed, List<String> added, Result result) {
        for (String key : List.of("effect", "priority", "resource", "action", "stepUpFactors",
                "riskThreshold", "riskAction", "dryRun", "enabled", "subjectType", "resourceType")) {
            String before = valueOf(removed, key);
            String after = valueOf(added, key);
            if (before == null && after == null) {
                continue;
            }
            if (before == null) {
                result.getSummary().add("新增 " + key + " = " + after);
            } else if (after == null) {
                result.getSummary().add("移除 " + key + " = " + before);
            } else if (!before.equals(after)) {
                result.getSummary().add(key + " 由 " + before + " 改为 " + after);
            }
        }
        int whenAdded = (int) added.stream().filter(LineDiff::isConditionLine).count();
        int whenRemoved = (int) removed.stream().filter(LineDiff::isConditionLine).count();
        if (whenAdded > 0 || whenRemoved > 0) {
            result.getSummary().add("when 条件变更：新增 " + whenAdded + " 行，删除 " + whenRemoved + " 行");
        }
    }

    private static boolean isConditionLine(String line) {
        if (line == null || line.isBlank()) {
            return false;
        }
        String lower = line.toLowerCase(java.util.Locale.ROOT);
        return lower.contains(" and ") || lower.contains(" or ") || lower.startsWith("not ")
                || lower.contains(" contains") || lower.contains(" in ") || lower.contains(" matches ")
                || lower.contains(" between ") || lower.startsWith("when");
    }

    private static String valueOf(List<String> lines, String key) {
        for (String line : lines) {
            String trimmed = line.trim();
            int eq = trimmed.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String name = trimmed.substring(0, eq).trim();
            if (name.equalsIgnoreCase(key)) {
                return trimmed.substring(eq + 1).trim();
            }
        }
        return null;
    }

    private static List<String> lines(String text) {
        if (text == null || text.isEmpty()) {
            return List.of();
        }
        return Arrays.asList(text.replace("\r\n", "\n").replace('\r', '\n').split("\n", -1));
    }
}
