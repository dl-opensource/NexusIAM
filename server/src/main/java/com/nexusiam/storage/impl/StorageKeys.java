package com.nexusiam.storage.impl;

import com.nexusiam.asset.FileTypeGuard;
import com.nexusiam.common.util.CodecUtils;

import java.time.LocalDate;
import java.time.format.DateTimeFormatter;

/**
 * 对象 Key 生成：{directory}/{yyyyMMdd}/{uuid}.{ext}，按租户目录隔离并避免重名。
 */
public final class StorageKeys {

    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyyMMdd");

    private StorageKeys() {
    }

    public static String newKey(String directory, String originalFilename) {
        String dir = directory == null || directory.isBlank() ? "misc" : directory.replaceAll("^/+|/+$", "");
        String ext = extension(originalFilename);
        String name = CodecUtils.uuid();
        String day = LocalDate.now().format(DAY);
        return dir + "/" + day + "/" + name + (ext.isEmpty() ? "" : "." + ext);
    }

    public static String extension(String filename) {
        String clean = FileTypeGuard.sanitizeFilename(filename == null ? "" : filename);
        int dot = clean.lastIndexOf('.');
        if (dot < 0 || dot == clean.length() - 1) {
            return "";
        }
        String ext = clean.substring(dot + 1).toLowerCase();
        return ext.matches("[a-z0-9]{1,8}") ? ext : "";
    }
}
