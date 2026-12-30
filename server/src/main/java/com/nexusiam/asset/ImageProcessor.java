package com.nexusiam.asset;

import lombok.extern.slf4j.Slf4j;

import javax.imageio.ImageIO;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Logo 多尺寸裁剪：favicon(64x64) / 导航栏(高32) / 登录页(高64) / 邮件(高48)。
 * 仅用 JDK 自带 java.awt.image + ImageIO。SVG 不做位图处理，由调用方生成同 URL 引用。
 */
@Slf4j
public final class ImageProcessor {

    public static final String VARIANT_FAVICON = "favicon";
    public static final String VARIANT_NAV = "nav";
    public static final String VARIANT_LOGIN = "login";
    public static final String VARIANT_EMAIL = "email";

    private static final Pattern SVG_SIZE = Pattern.compile(
            "<svg[^>]*?\\bwidth\\s*=\\s*[\"']([\\d.]+)(?:px)?[\"'][^>]*?\\bheight\\s*=\\s*[\"']([\\d.]+)(?:px)?[\"']",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern SVG_VIEWBOX = Pattern.compile(
            "<svg[^>]*?\\bviewBox\\s*=\\s*[\"']\\s*[\\d.-]+\\s+[\\d.-]+\\s+([\\d.]+)\\s+([\\d.]+)",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL);

    private ImageProcessor() {
    }

    public static boolean isSvg(String contentType) {
        return "image/svg+xml".equalsIgnoreCase(contentType);
    }

    public static boolean isRasterImage(String contentType) {
        return contentType != null && contentType.startsWith("image/") && !isSvg(contentType);
    }

    /** 读取图片宽高，失败返回 null。 */
    public static int[] readDimensions(byte[] content, String contentType) {
        if (content == null || content.length == 0) {
            return null;
        }
        if (isSvg(contentType)) {
            return readSvgDimensions(new String(content, java.nio.charset.StandardCharsets.UTF_8));
        }
        try {
            BufferedImage image = ImageIO.read(new ByteArrayInputStream(content));
            if (image == null) {
                return null;
            }
            return new int[]{image.getWidth(), image.getHeight()};
        } catch (Exception e) {
            log.debug("read image dimensions failed: {}", e.getMessage());
            return null;
        }
    }

    public static int[] readSvgDimensions(String svg) {
        Matcher m = SVG_SIZE.matcher(svg);
        if (m.find()) {
            return new int[]{(int) Double.parseDouble(m.group(1)), (int) Double.parseDouble(m.group(2))};
        }
        Matcher vb = SVG_VIEWBOX.matcher(svg);
        if (vb.find()) {
            return new int[]{(int) Double.parseDouble(vb.group(1)), (int) Double.parseDouble(vb.group(2))};
        }
        return null;
    }

    /**
     * 生成四个尺寸变体（PNG 字节）。非位图（SVG/PDF 等）返回空 Map。
     */
    public static Map<String, byte[]> generateVariants(byte[] content, String contentType) {
        Map<String, byte[]> out = new LinkedHashMap<>();
        if (!isRasterImage(contentType)) {
            return out;
        }
        try {
            BufferedImage source = ImageIO.read(new ByteArrayInputStream(content));
            if (source == null) {
                return out;
            }
            out.put(VARIANT_FAVICON, toPng(scaleSquare(source, 64)));
            out.put(VARIANT_NAV, toPng(scaleByHeight(source, 32)));
            out.put(VARIANT_LOGIN, toPng(scaleByHeight(source, 64)));
            out.put(VARIANT_EMAIL, toPng(scaleByHeight(source, 48)));
        } catch (Exception e) {
            log.warn("generate logo variants failed: {}", e.getMessage());
        }
        return out;
    }

    /** 等比缩放到指定高度，宽度按比例。 */
    public static BufferedImage scaleByHeight(BufferedImage source, int targetHeight) {
        int h = source.getHeight();
        if (h <= 0) {
            return source;
        }
        int w = Math.max(1, (int) Math.round(source.getWidth() * (targetHeight / (double) h)));
        return draw(source, w, targetHeight, false);
    }

    /** 等比缩放并居中放入正方形透明画布（favicon）。 */
    public static BufferedImage scaleSquare(BufferedImage source, int size) {
        int w = source.getWidth();
        int h = source.getHeight();
        double ratio = Math.min(size / (double) Math.max(1, w), size / (double) Math.max(1, h));
        int tw = Math.max(1, (int) Math.round(w * ratio));
        int th = Math.max(1, (int) Math.round(h * ratio));
        return draw(source, tw, th, true, size);
    }

    private static BufferedImage draw(BufferedImage source, int w, int h, boolean centerInSquare) {
        return draw(source, w, h, centerInSquare, 0);
    }

    private static BufferedImage draw(BufferedImage source, int w, int h, boolean centerInSquare, int square) {
        int canvasW = centerInSquare ? square : w;
        int canvasH = centerInSquare ? square : h;
        BufferedImage target = new BufferedImage(canvasW, canvasH, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = target.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_INTERPOLATION, RenderingHints.VALUE_INTERPOLATION_BILINEAR);
            g.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int x = (canvasW - w) / 2;
            int y = (canvasH - h) / 2;
            g.drawImage(source, x, y, w, h, null);
        } finally {
            g.dispose();
        }
        return target;
    }

    private static byte[] toPng(BufferedImage image) throws java.io.IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ImageIO.write(image, "png", bos);
        return bos.toByteArray();
    }
}
