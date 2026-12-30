package com.nexusiam.policy.dsl;

import java.util.List;

/**
 * CIDR 网段匹配器，由内置函数 {@code cidr(...)} 构造。
 * 作为一等值参与 in / contains / == 运算。
 */
public record CidrSet(List<String> patterns) {

    public boolean matches(Object ip) {
        if (ip == null || patterns == null || patterns.isEmpty()) {
            return false;
        }
        if (ip instanceof List<?> list) {
            return list.stream().anyMatch(this::matches);
        }
        String text = String.valueOf(ip).trim();
        if (text.isEmpty()) {
            return false;
        }
        for (String pattern : patterns) {
            if (com.nexusiam.common.util.IpUtils.inCidr(text, pattern)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public String toString() {
        return "cidr(" + String.join(",", patterns) + ")";
    }
}
