package com.nexusiam.template.render;

import lombok.Builder;
import lombok.Data;

/**
 * 邮件品牌外壳：Logo、主题色点缀、页脚（租户名/版权/退订链接）。
 * 简约黑白风格：白底、深灰正文、细分割线，仅按钮与链接使用品牌主色。
 * 纯字符串拼接，保证邮件客户端兼容（table 布局 + 内联样式）。
 */
public final class BrandShellRenderer {

    private BrandShellRenderer() {
    }

    @Data
    @Builder
    public static class ShellInput {
        private String logoUrl;
        private String platformName;
        private String tenantName;
        private String primaryColor;
        private String innerHtml;
        @Builder.Default
        private boolean footerEnabled = true;
        private String copyrightText;
        private String currentYear;
        @Builder.Default
        private boolean unsubscribeEnabled = false;
        private String unsubscribeUrl;
    }

    public static String render(ShellInput input) {
        String primary = input.getPrimaryColor() == null || input.getPrimaryColor().isBlank()
                ? "#111111" : input.getPrimaryColor();
        String platform = input.getPlatformName() == null || input.getPlatformName().isBlank()
                ? "NexusIAM" : input.getPlatformName();
        String year = input.getCurrentYear() == null
                ? String.valueOf(java.time.Year.now().getValue()) : input.getCurrentYear();

        StringBuilder sb = new StringBuilder(2048);
        sb.append("<!DOCTYPE html>\n")
                .append("<html lang=\"zh-CN\" xmlns=\"http://www.w3.org/1999/xhtml\">\n<head>\n")
                .append("<meta charset=\"UTF-8\"/>\n")
                .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\"/>\n")
                .append("<meta http-equiv=\"X-UA-Compatible\" content=\"IE=edge\"/>\n")
                .append("<title>").append(BlockRenderer.escapeText(platform)).append("</title>\n")
                .append("</head>\n<body style=\"margin:0;padding:0;background:#f5f5f5;")
                .append("-webkit-text-size-adjust:100%;\">\n")
                .append("<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" ")
                .append("style=\"background:#f5f5f5;padding:24px 12px;\">\n<tr><td align=\"center\">\n")
                .append("<table role=\"presentation\" width=\"600\" cellpadding=\"0\" cellspacing=\"0\" ")
                .append("style=\"width:100%;max-width:600px;background:#ffffff;border:1px solid #e5e5e5;\">\n");

        // 头部：Logo 或平台名，黑白简约
        sb.append("<tr><td style=\"padding:28px 40px 20px;border-bottom:1px solid #eeeeee;\">");
        if (input.getLogoUrl() != null && !input.getLogoUrl().isBlank()) {
            sb.append("<img src=\"").append(BlockRenderer.escapeAttr(input.getLogoUrl()))
                    .append("\" alt=\"").append(BlockRenderer.escapeAttr(platform))
                    .append("\" height=\"32\" style=\"height:32px;width:auto;border:0;display:block;\"/>");
        } else {
            sb.append("<span style=\"font-size:18px;font-weight:600;color:#111111;letter-spacing:0.5px;\">")
                    .append(BlockRenderer.escapeText(platform)).append("</span>");
        }
        sb.append("</td></tr>\n");

        // 正文
        sb.append("<tr><td style=\"padding:28px 40px;font-family:-apple-system,BlinkMacSystemFont,")
                .append("'Segoe UI','PingFang SC','Hiragino Sans GB','Microsoft YaHei',Arial,sans-serif;")
                .append("font-size:14px;line-height:1.7;color:#333333;\">\n")
                .append(input.getInnerHtml() == null ? "" : input.getInnerHtml())
                .append("\n</td></tr>\n");

        // 页脚：租户名 / 版权 / 退订
        if (input.isFooterEnabled()) {
            sb.append("<tr><td style=\"padding:20px 40px 28px;border-top:1px solid #eeeeee;")
                    .append("font-size:12px;line-height:1.8;color:#999999;text-align:center;")
                    .append("font-family:Arial,'PingFang SC','Microsoft YaHei',sans-serif;\">");
            String tenantName = input.getTenantName();
            if (tenantName != null && !tenantName.isBlank()) {
                sb.append(BlockRenderer.escapeText(tenantName)).append(" &middot; ");
            }
            sb.append(BlockRenderer.escapeText(platform));
            if (input.getCopyrightText() != null && !input.getCopyrightText().isBlank()) {
                sb.append("<br/>").append(BlockRenderer.escapeText(input.getCopyrightText()));
            } else {
                sb.append("<br/>&copy; ").append(BlockRenderer.escapeText(year)).append(" ")
                        .append(BlockRenderer.escapeText(platform));
            }
            if (input.isUnsubscribeEnabled() && input.getUnsubscribeUrl() != null
                    && !input.getUnsubscribeUrl().isBlank()) {
                sb.append("<br/><a href=\"").append(BlockRenderer.escapeAttr(input.getUnsubscribeUrl()))
                        .append("\" style=\"color:").append(primary)
                        .append(";text-decoration:underline;font-size:12px;\">退订此类邮件 / Unsubscribe</a>");
            }
            sb.append("</td></tr>\n");
        }

        sb.append("</table>\n</td></tr>\n</table>\n</body>\n</html>");
        return sb.toString();
    }
}
