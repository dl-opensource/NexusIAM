package com.nexusiam.common.util;

/**
 * 导出 CSV 时对单元格内容的安全处理。
 *
 * <p>导出文件会被合规人员用 Excel / WPS 打开，而表里大量字段是外部可控文本
 * （用户显示名、角色名、审查意见、错误信息都在其中）。以 {@code = + - @}、制表符或回车开头的
 * 单元格会被表格软件当成公式执行，一次「导出给外审」就是一次 DDE / 远程模板注入的机会。</p>
 *
 * <p>这里只做<b>这一条安全规则</b>，引号与逗号的转义交给各自的写出器
 * （{@code CSVPrinter} 或手写的 {@code escape}）——两种写出器的转义时机不同，
 * 但「公式注入必须先中和」对它们是一样的。审计导出与审查报告导出共用本类，
 * 避免两个导出各写一遍再慢慢漂移。</p>
 */
public final class CsvUtils {

    private CsvUtils() {
    }

    /**
     * 中和公式注入：可疑首字符前加单引号，让表格软件把它当文本。
     *
     * <p>返回的是「可以安全交给写出器」的原文，调用方仍需负责引号与逗号的转义。</p>
     */
    public static String neutralize(String raw) {
        if (raw == null || raw.isEmpty()) {
            return raw == null ? "" : raw;
        }
        char first = raw.charAt(0);
        if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
            return "'" + raw;
        }
        return raw;
    }
}
