package com.nexusiam.captcha;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import javax.imageio.ImageIO;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.Stroke;
import java.awt.geom.AffineTransform;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.SecureRandom;

/**
 * 算式验证码的位图渲染。只用 JDK 自带的 {@code java.awt.image} 与 {@code javax.imageio}，
 * 与 {@code com.nexusiam.asset.ImageProcessor} 同一套依赖，不引入任何图形库。
 *
 * <p>干扰手法的选择依据为抑制自动识别且不影响人工识读：</p>
 * <ul>
 *   <li>逐字符旋转 + 基线抖动：破坏字符的行对齐与连通域，使切割式识别失效；</li>
 *   <li>干扰线绘制在文字之上而非之下：绘制在下方会使识别器获得干净的二值图；</li>
 *   <li>底色取浅色随机色、字色取深色随机色：门户有明暗两套主题，图片自带底色可
 *       在深色卡片上保持可辨，同时保证字与底具备足够明度差。</li>
 * </ul>
 *
 * <p>所有随机量来自 {@link SecureRandom}，不使用 {@code Math.random()}：
 * 其 {@code Random} 为 48 位线性同余，观察少量输出即可推出内部状态，
 * 进而预测后续所有图片的干扰参数。验证码的安全性依赖随机数不可预测。</p>
 */
@Slf4j
@Component
public class CaptchaImageRenderer {

    private static final SecureRandom RANDOM = new SecureRandom();

    /** 单字符最大旋转角（度）。超过该值会与相邻字符重叠，导致无法识读。 */
    private static final double MAX_ROTATION_DEGREES = 22.0;

    /** 字号相对画布高度的比例。 */
    private static final double FONT_HEIGHT_RATIO = 0.62;

    /** 缩放兜底下限：低于该字号在 120x40 画布上不可读，此时直接失败。 */
    private static final int MIN_FONT_SIZE = 10;

    /** 字体不可用时的告警仅记录一次，避免匿名接口被高频调用时产生大量日志。 */
    private static volatile boolean fontWarningLogged;

    /**
     * 渲染一张 PNG。
     *
     * @param expression 完整题面（含 {@code = ?}），按逐字符打散绘制；
     *                   调用方不得将其写入日志，题面等价于答案
     * @param width      画布宽度，由调用方收敛到合理区间
     * @param height     画布高度，同上
     * @param noiseLines 干扰线条数
     * @throws IOException 编码失败，或运行镜像里没有任何可用字体
     */
    public byte[] renderPng(String expression, int width, int height, int noiseLines) throws IOException {
        BufferedImage image = new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = image.createGraphics();
        try {
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g.setRenderingHint(RenderingHints.KEY_RENDERING, RenderingHints.VALUE_RENDER_QUALITY);
            g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);

            g.setColor(lightColor());
            g.fillRect(0, 0, width, height);

            drawExpression(g, expression, width, height);
            drawNoise(g, width, height, noiseLines);
        } finally {
            g.dispose();
        }

        ByteArrayOutputStream out = new ByteArrayOutputStream(width * height / 4 + 256);
        if (!ImageIO.write(image, "png", out)) {
            throw new IOException("PNG 编码器不可用");
        }
        return out.toByteArray();
    }

    /**
     * 逐字符绘制题面。
     *
     * <p>字号先按画布高度确定，再按实际总宽回缩：配置的宽高可由运维调整，
     * 固定字号会在窄画布上使 {@code = ?} 超出边界，题面缺少问号。</p>
     */
    private void drawExpression(Graphics2D g, String expression, int width, int height) throws IOException {
        int padding = Math.max(4, width / 20);
        int available = Math.max(1, width - padding * 2);
        int jitter = Math.max(1, height / 14);

        int fontSize = Math.max(MIN_FONT_SIZE, (int) Math.round(height * FONT_HEIGHT_RATIO));
        Font font = new Font(Font.SANS_SERIF, Font.BOLD, fontSize);
        g.setFont(font);
        FontMetrics metrics = g.getFontMetrics();
        requireUsableFont(metrics);

        int spacing = Math.max(1, fontSize / 8);
        int total = totalWidth(metrics, expression, spacing);
        if (total > available) {
            fontSize = Math.max(MIN_FONT_SIZE, (int) Math.floor((double) fontSize * available / total));
            font = new Font(Font.SANS_SERIF, Font.BOLD, fontSize);
            g.setFont(font);
            metrics = g.getFontMetrics();
            spacing = Math.max(1, fontSize / 8);
            total = totalWidth(metrics, expression, spacing);
        }

        int x = padding + Math.max(0, (available - total) / 2);
        int baseline = (height - metrics.getHeight()) / 2 + metrics.getAscent();
        double maxRotation = Math.toRadians(MAX_ROTATION_DEGREES);

        for (int i = 0; i < expression.length(); i++) {
            char c = expression.charAt(i);
            int advance = Math.max(1, metrics.charWidth(c));
            int offsetY = baseline + RANDOM.nextInt(jitter * 2 + 1) - jitter;
            double angle = (RANDOM.nextDouble() * 2 - 1) * maxRotation;

            AffineTransform saved = g.getTransform();
            // 绕字符自身中心旋转：绕原点旋转会使整行移出画布
            g.rotate(angle, x + advance / 2.0, offsetY - metrics.getAscent() / 2.0);
            g.setColor(darkColor());
            g.drawString(String.valueOf(c), x, offsetY);
            g.setTransform(saved);

            x += advance + spacing;
        }
    }

    /** 干扰线与散点。干扰线可被识别器按直线检测滤除，散点用于打散字符笔画。 */
    private void drawNoise(Graphics2D g, int width, int height, int noiseLines) {
        Stroke saved = g.getStroke();
        for (int i = 0; i < noiseLines; i++) {
            g.setColor(midColor());
            g.setStroke(new BasicStroke(0.8f + RANDOM.nextFloat() * 0.9f,
                    BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            g.drawLine(RANDOM.nextInt(width), RANDOM.nextInt(height),
                    RANDOM.nextInt(width), RANDOM.nextInt(height));
        }
        for (int i = 0; i < width / 4; i++) {
            g.setColor(midColor());
            g.fillOval(RANDOM.nextInt(width), RANDOM.nextInt(height),
                    1 + RANDOM.nextInt(2), 1 + RANDOM.nextInt(2));
        }
        g.setStroke(saved);
    }

    private static int totalWidth(FontMetrics metrics, String expression, int spacing) {
        int total = 0;
        for (int i = 0; i < expression.length(); i++) {
            total += Math.max(1, metrics.charWidth(expression.charAt(i)));
        }
        return total + spacing * Math.max(0, expression.length() - 1);
    }

    /**
     * 运行镜像中没有任何字体时，AWT 不报错，仅绘制空白，用户看到纯色图并反复刷新失败，
     * 线索仅存在于服务端日志。因此此处主动探测并失败。
     */
    private static void requireUsableFont(FontMetrics metrics) throws IOException {
        if (metrics.stringWidth("08") > 0) {
            return;
        }
        if (!fontWarningLogged) {
            fontWarningLogged = true;
            log.error("图形验证码无法渲染：JVM 未解析到任何可用字形（逻辑字体 SansSerif 为空）。"
                    + "运行镜像需要 fontconfig 与一套基础字体，Debian/Ubuntu 系执行 "
                    + "apt-get install -y fontconfig fonts-dejavu-core 后重建镜像。");
        }
        throw new IOException("运行环境缺少可用字体，无法生成验证码图片");
    }

    /** 浅色底：明度 0.90~1.00、饱和度不超过 0.18，保证与深色字的明度差。 */
    private static Color lightColor() {
        return Color.getHSBColor(RANDOM.nextFloat(), RANDOM.nextFloat() * 0.18f, 0.90f + RANDOM.nextFloat() * 0.10f);
    }

    /** 深色字：明度 0.15~0.45。上界取 0.45 以在浅色底上保留足够对比度。 */
    private static Color darkColor() {
        return Color.getHSBColor(RANDOM.nextFloat(), 0.45f + RANDOM.nextFloat() * 0.45f,
                0.15f + RANDOM.nextFloat() * 0.30f);
    }

    /** 中间调干扰：过深会覆盖笔画，过浅不产生干扰作用。 */
    private static Color midColor() {
        return Color.getHSBColor(RANDOM.nextFloat(), 0.30f + RANDOM.nextFloat() * 0.30f,
                0.55f + RANDOM.nextFloat() * 0.20f);
    }
}
