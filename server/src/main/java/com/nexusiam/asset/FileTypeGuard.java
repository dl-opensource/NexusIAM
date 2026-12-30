package com.nexusiam.asset;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 上传文件守卫：文件名清洗、类型白名单、魔数探测（不可仅依据 Content-Type）。
 */
public final class FileTypeGuard {

    public static final long MAX_SIZE_BYTES = 10L * 1024 * 1024;

    private static final Set<String> ALLOWED = Set.of(
            "image/png", "image/svg+xml", "image/jpeg", "image/webp", "image/gif",
            "application/pdf", "text/csv", "application/json");

    private static final Map<String, String> EXT_TO_MIME = Map.ofEntries(
            Map.entry("png", "image/png"),
            Map.entry("svg", "image/svg+xml"),
            Map.entry("jpg", "image/jpeg"),
            Map.entry("jpeg", "image/jpeg"),
            Map.entry("webp", "image/webp"),
            Map.entry("gif", "image/gif"),
            Map.entry("pdf", "application/pdf"),
            Map.entry("csv", "text/csv"),
            Map.entry("json", "application/json"));

    private FileTypeGuard() {
    }

    /** 去除路径分隔符、控制字符与危险序列，仅保留安全字符。 */
    public static String sanitizeFilename(String raw) {
        if (raw == null || raw.isBlank()) {
            return "unnamed";
        }
        String name = raw.replace('\\', '/');
        int slash = name.lastIndexOf('/');
        if (slash >= 0) {
            name = name.substring(slash + 1);
        }
        StringBuilder sb = new StringBuilder(name.length());
        for (char c : name.toCharArray()) {
            if (c < 0x20 || c == 0x7f) {
                continue;
            }
            if (c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"'
                    || c == '<' || c == '>' || c == '|') {
                sb.append('_');
            } else {
                sb.append(c);
            }
        }
        String cleaned = sb.toString().trim();
        while (cleaned.startsWith(".")) {
            cleaned = cleaned.substring(1);
        }
        cleaned = cleaned.replace("..", ".");
        if (cleaned.isBlank()) {
            return "unnamed";
        }
        return cleaned.length() > 200 ? cleaned.substring(cleaned.length() - 200) : cleaned;
    }

    /** 通过魔数探测真实 MIME；无法识别时返回 null。 */
    public static String sniffContentType(byte[] head) {
        if (head == null || head.length < 4) {
            return null;
        }
        if (startsWith(head, new int[]{0x89, 0x50, 0x4E, 0x47})) {
            return "image/png";
        }
        if (startsWith(head, new int[]{0xFF, 0xD8, 0xFF})) {
            return "image/jpeg";
        }
        if (startsWith(head, new int[]{0x47, 0x49, 0x46, 0x38})) {
            return "image/gif";
        }
        if (head.length >= 12
                && startsWith(head, new int[]{0x52, 0x49, 0x46, 0x46})
                && head[8] == 'W' && head[9] == 'E' && head[10] == 'B' && head[11] == 'P') {
            return "image/webp";
        }
        if (startsWith(head, new int[]{0x25, 0x50, 0x44, 0x46})) {
            return "application/pdf";
        }
        String text = new String(head, 0, Math.min(head.length, 512), StandardCharsets.UTF_8).trim();
        if (text.startsWith("<?xml") || text.startsWith("<svg")) {
            return "image/svg+xml";
        }
        if (text.startsWith("{") || text.startsWith("[")) {
            return "application/json";
        }
        return null;
    }

    /**
     * 双重校验：声明的 Content-Type、扩展名与魔数三者必须落在同一白名单类型族内。
     * 返回最终确认的 MIME。
     */
    public static String validate(String declaredContentType, String filename, byte[] head, long size) {
        if (size > MAX_SIZE_BYTES) {
            throw new BizException(ErrorCode.PAYLOAD_TOO_LARGE, "文件大小超过 10MB 限制");
        }
        if (size <= 0) {
            throw new BizException(ErrorCode.FILE_UPLOAD_FAILED, "文件内容为空");
        }
        String sniffed = sniffContentType(head);
        String byExt = extensionMime(filename);
        String declared = declaredContentType == null ? null
                : declaredContentType.toLowerCase(Locale.ROOT).split(";")[0].trim();

        if (declared != null && !ALLOWED.contains(declared) && !"text/plain".equals(declared)
                && !"application/octet-stream".equals(declared)) {
            throw new BizException(ErrorCode.FILE_TYPE_NOT_ALLOWED,
                    "不支持的文件类型，仅允许 PNG/SVG/JPG/WebP/GIF/PDF/CSV/JSON");
        }
        // 文本类（CSV）无稳定魔数，探测不到时依据扩展名/声明判定
        String resolved = sniffed != null ? sniffed : (byExt != null ? byExt : declared);
        if (resolved == null || !ALLOWED.contains(resolved)) {
            throw new BizException(ErrorCode.FILE_TYPE_NOT_ALLOWED,
                    "不支持的文件类型，仅允许 PNG/SVG/JPG/WebP/GIF/PDF/CSV/JSON");
        }
        if (sniffed != null) {
            if (byExt != null && !sameFamily(sniffed, byExt)) {
                throw new BizException(ErrorCode.FILE_TYPE_NOT_ALLOWED, "文件扩展名与真实内容不一致");
            }
            if (declared != null && ALLOWED.contains(declared) && !sameFamily(sniffed, declared)) {
                throw new BizException(ErrorCode.FILE_TYPE_NOT_ALLOWED, "文件真实内容与声明类型不一致");
            }
        }
        return resolved;
    }

    public static boolean isAllowed(String mime) {
        return mime != null && ALLOWED.contains(mime.toLowerCase(Locale.ROOT));
    }

    public static Set<String> allowedTypes() {
        return ALLOWED;
    }

    private static boolean sameFamily(String a, String b) {
        if (a.equals(b)) {
            return true;
        }
        if (a.startsWith("text/") && b.startsWith("text/")) {
            return true;
        }
        return isRaster(a) && isRaster(b);
    }

    private static boolean isRaster(String mime) {
        return "image/png".equals(mime) || "image/jpeg".equals(mime) || "image/gif".equals(mime)
                || "image/webp".equals(mime);
    }

    private static String extensionMime(String filename) {
        if (filename == null) {
            return null;
        }
        int dot = filename.lastIndexOf('.');
        if (dot < 0 || dot == filename.length() - 1) {
            return null;
        }
        return EXT_TO_MIME.get(filename.substring(dot + 1).toLowerCase(Locale.ROOT));
    }

    private static boolean startsWith(byte[] data, int[] magic) {
        if (data.length < magic.length) {
            return false;
        }
        for (int i = 0; i < magic.length; i++) {
            if ((data[i] & 0xFF) != magic[i]) {
                return false;
            }
        }
        return true;
    }
}
