package com.nexusiam.captcha;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.Builder;
import lombok.Data;

/**
 * 下发给登录门户的验证码视图。
 *
 * <p>字段集合刻意收窄：仅包含票据、图片与渲染所需的元信息。算式题面已绘制在图片中，
 * 因此此处既不能带答案，也不能带任何可推出答案的中间量（随机种子、运算符、操作数）。
 * 接口匿名可达，每增加一个字段即增加一条绕过图片直接计算答案的路径。</p>
 */
@Data
@Builder
@Schema(description = "图形验证码下发结果")
public class CaptchaView {

    @Schema(description = "一次性票据。提交登录/注册时与答案一起回传，按租户隔离，核销一次即失效")
    private String captchaToken;

    @Schema(description = "内联 PNG，形如 data:image/png;base64,...，可直接用于 <img src>")
    private String image;

    @Schema(description = "票据有效期（秒），门户据此提示用户或自动刷新")
    private int expiresInSeconds;

    @Schema(description = "挑战形态，当前恒为 ARITHMETIC")
    private String mode;

    @Schema(description = "图片宽度（像素），供门户预留占位尺寸，避免布局跳动")
    private int width;

    @Schema(description = "图片高度（像素）")
    private int height;
}
