package com.nexusiam.mfa.impl;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;

import java.io.ByteArrayOutputStream;
import java.util.Map;

/**
 * 二维码生成，输出 data:image/png;base64 形式，前端可直接放进 img src。
 */
public final class QrCodeUtils {

    private QrCodeUtils() {
    }

    public static String pngDataUrl(String content, int size) {
        int dimension = size <= 0 ? 240 : size;
        try {
            QRCodeWriter writer = new QRCodeWriter();
            BitMatrix matrix = writer.encode(content, BarcodeFormat.QR_CODE, dimension, dimension,
                    Map.of(EncodeHintType.CHARACTER_SET, "UTF-8",
                            EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M,
                            EncodeHintType.MARGIN, 1));
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            MatrixToImageWriter.writeToStream(matrix, "PNG", out);
            return "data:image/png;base64," + CodecUtils.base64Encode(out.toByteArray());
        } catch (Exception e) {
            throw new BizException(ErrorCode.INTERNAL_ERROR, "二维码生成失败: " + e.getMessage(), e);
        }
    }
}
