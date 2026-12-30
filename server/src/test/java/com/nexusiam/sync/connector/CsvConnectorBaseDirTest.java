package com.nexusiam.sync.connector;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CSV 身份源 {@code filePath} 的目录边界（真文件系统，用 @TempDir，无 Spring / 无 DB）。
 *
 * <p>这一项配置是<b>租户管理员</b>填的，而服务端随后就按它读文件。没有边界时，
 * {@code filePath=../../../../etc/passwd}（以及任何一份能落到磁盘上的服务端文件，
 * 比如另一个租户上传的 CSV、配置文件里的密钥路径）就成了一次跨租户的任意文件读取。</p>
 *
 * <p>之所以值得单独一类：判据是 {@code toRealPath()} 之后的前缀比较，
 * 而这正好是「软链接可以让一个看着在目录内的路径指到外面」与
 * 「基目录自己可能是软链接」两种相反方向的交汇处——前者要拒，后者要放行，只有真跑文件系统才分得清。</p>
 */
class CsvConnectorBaseDirTest {

    @TempDir
    Path base;

    @TempDir
    Path outside;

    private CsvConnector connector;

    @BeforeEach
    void wireBaseDir() {
        connector = new CsvConnector();
        ReflectionTestUtils.setField(connector, "csvBaseDir", base.toString());
    }

    // ================================================================== 目录内可用

    @Test
    @DisplayName("基目录内的文件照常读出来：守卫不该改变正常配置的语义")
    void readsAFileInsideTheBaseDir() throws IOException {
        Files.writeString(base.resolve("hr.csv"), "userName\nzhangsan\n");

        assertEquals("userName\nzhangsan\n", content("hr.csv"));
    }

    @Test
    @DisplayName("相对路径按基目录解析，不依赖进程工作目录；子目录同样可以")
    void relativePathResolvesAgainstBaseDir() throws IOException {
        Files.createDirectories(base.resolve("2026"));
        Files.writeString(base.resolve("2026/hr.csv"), "userName\nlisi\n");

        assertEquals("userName\nlisi\n", content("2026/hr.csv"));
        // 同一个文件的绝对写法也要通过：管理员从文件管理器里复制出来的就是绝对路径
        assertEquals("userName\nlisi\n", content(base.resolve("2026/hr.csv").toString()));
    }

    @Test
    @DisplayName("路径里的 .. 只要最终落在目录内就放行：判据是结果，不是字面写法")
    void dotSegmentsInsideTheBaseDirAreFine() throws IOException {
        Files.createDirectories(base.resolve("a"));
        Files.writeString(base.resolve("a/hr.csv"), "userName\nwangwu\n");

        assertEquals("userName\nwangwu\n", content("a/../a/hr.csv"));
    }

    // ================================================================== 目录外必拒

    @Test
    @DisplayName("相对路径跳出基目录：拒绝")
    void relativeEscapeIsRejected() throws IOException {
        Files.writeString(outside.resolve("secret.csv"), "userName\nsomeone\n");

        ConnectorException error = assertThrows(ConnectorException.class,
                () -> content("../" + outside.getFileName() + "/secret.csv"));

        assertTrue(error.getMessage().contains("允许的目录"), error.getMessage());
        assertTrue(error.isFatal(), "越界读取必须中止整轮任务");
    }

    @Test
    @DisplayName("绝对路径指向目录外：拒绝，且不把解析后的真实路径回显出去")
    void absoluteEscapeIsRejected() throws IOException {
        Path secret = outside.resolve("secret.csv");
        Files.writeString(secret, "userName\nsomeone\n");

        ConnectorException error = assertThrows(ConnectorException.class, () -> content(secret.toString()));

        assertTrue(error.getMessage().contains("允许的目录"), error.getMessage());
        // 报错会回到控制台。把服务端真实路径原样带回去，等于给下一次探测当提示
        assertTrue(!error.getMessage().contains(secret.toString()), error.getMessage());
    }

    @Test
    @DisplayName("软链接把目录内的路径指到目录外：判据用真实路径，所以仍拒")
    void symlinkOutOfTheBaseDirIsRejected() throws IOException {
        Path target = outside.resolve("secret.csv");
        Files.writeString(target, "userName\nsomeone\n");
        Path link = base.resolve("link.csv");
        try {
            Files.createSymbolicLink(link, target);
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            // Windows 上建软链需要特权或开发者模式；跳过而不是放宽断言，否则这条规则没有守卫
            Assumptions.assumeTrue(false, "当前环境不支持创建软链接: " + e);
        }

        ConnectorException error = assertThrows(ConnectorException.class, () -> content("link.csv"));

        assertTrue(error.getMessage().contains("允许的目录"), error.getMessage());
    }

    @Test
    @DisplayName("基目录本身是软链接时照常可读：否则这类部署每一次 CSV 都会被误判成穿越")
    void baseDirBehindASymlinkStillWorks() throws IOException {
        Path real = outside.resolve("real-data");
        Files.createDirectories(real);
        Files.writeString(real.resolve("hr.csv"), "userName\nzhaoliu\n");
        Path linkBase = base.resolve("data-link");
        try {
            Files.createSymbolicLink(linkBase, real);
        } catch (IOException | UnsupportedOperationException | SecurityException e) {
            Assumptions.assumeTrue(false, "当前环境不支持创建软链接: " + e);
        }
        ReflectionTestUtils.setField(connector, "csvBaseDir", linkBase.toString());

        assertEquals("userName\nzhaoliu\n", content("hr.csv"));
    }

    // ================================================================== 其它输入形态

    @Test
    @DisplayName("路径里的 NUL 先拒：它在底层 API 里会被截断，判据于是作用在另一个路径上")
    void nulByteIsRejected() {
        ConnectorException error = assertThrows(ConnectorException.class, () -> content("hr.csv\0.txt"));

        assertTrue(error.getMessage().contains("非法字符"), error.getMessage());
    }

    @Test
    @DisplayName("文件不存在时只报文件名：整段路径是服务端文件系统的信息，而这一句会回到控制台")
    void missingFileReportsOnlyTheFileName() {
        ConnectorException error = assertThrows(ConnectorException.class, () -> content("nope.csv"));

        assertTrue(error.getMessage().contains("nope.csv"), error.getMessage());
        assertTrue(!error.getMessage().contains(base.toString()), error.getMessage());
    }

    @Test
    @DisplayName("基目录留空按 data 处理：未配置的部署不允许任意路径")
    void blankBaseDirFallsBackToData() {
        ReflectionTestUtils.setField(connector, "csvBaseDir", "  ");

        // 落到 ./data 之下；进程工作目录不在那里，所以这是一个「读不到」而不是「随便读」的结果
        assertThrows(ConnectorException.class, () -> content("../../etc/passwd"));
    }

    private String content(String filePath) {
        return connector.resolveContent(SourceConfig.builder()
                .sourceId(1L)
                .type("CSV")
                .config(Map.of("filePath", filePath))
                .build());
    }
}
