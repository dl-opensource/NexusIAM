package com.nexusiam.sso.proxy;

import com.baomidou.mybatisplus.annotation.FieldStrategy;
import com.baomidou.mybatisplus.core.MybatisConfiguration;
import com.baomidou.mybatisplus.core.config.GlobalConfig;
import com.baomidou.mybatisplus.core.metadata.TableFieldInfo;
import com.baomidou.mybatisplus.core.metadata.TableInfo;
import com.baomidou.mybatisplus.core.metadata.TableInfoHelper;
import com.baomidou.mybatisplus.core.toolkit.GlobalConfigUtils;
import org.apache.ibatis.builder.MapperBuilderAssistant;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 固定代理路由「留空 = 清空」这七列会被真正写进 UPDATE 语句。
 *
 * <p>缺陷成因：{@code application.yml} 里全局配置为 {@code update-strategy: not_null}，
 * MyBatis-Plus 据此给每一列的 SET 子句包一层 {@code <if test="xx != null">}；
 * 而 {@code ProxyRouteService.apply} 用 null 表达「管理员清空了该字段」
 * （{@code validateHost} / {@code validateUpstreamUrl} / {@code validateAppId} /
 * {@code ProxyRouteVO.normalizeCsv} / {@code validateHeaderMappings} 收到空值一律返回 null）。
 * 两者冲突时，界面上把关联应用或要求角色清空再保存会得到一次 200，库里的旧值却保持不变——
 * 路由继续按旧白名单放行，且没有任何位置能看出这次编辑未生效。控制台侧也明确约定
 * 「空串会被服务端当成有一个空白元素的白名单，必须显式置 null 才是不限制」，
 * 即该 null 的语义就是清空。</p>
 *
 * <p>处理方式是给这七列标注 {@code @TableField(updateStrategy = FieldStrategy.ALWAYS)}。
 * 断言直接读 MyBatis-Plus 生成 UPDATE 时真正插值的那段 SQL 片段
 * （{@link TableFieldInfo#getSqlSet(String)}，{@code getAllSqlSet} 将其逐列拼接），
 * 因此覆盖的是生产接线本身，而不是重复声明注解：移除任何一个 {@code ALWAYS}，
 * 对应列的片段会重新出现 {@code <if>} 包裹，测试即失败。</p>
 *
 * <p>列的清单依据 DDL：{@code 02_protocol_app.sql} 里 {@code nxi_proxy_route}
 * 恰好有七列是 {@code DEFAULT NULL}，与本测试的七个参数一一对应；
 * 其余列都是 {@code NOT NULL}，服务侧也不会写入 null。</p>
 *
 * <p>不需要数据库：{@code TableInfo} 是纯元数据，初始化只依赖 {@code Configuration}
 * 上挂的 {@code GlobalConfig}。此处显式把全局策略设为 {@code NOT_NULL} 与
 * {@code application.yml} 对齐，避免框架默认值变化后本测试失去判据。</p>
 */
@DisplayName("代理路由实体的可清空列必须无条件进入 UPDATE SET")
class ProxyRouteEntityUpdateStrategyTest {

    private static Map<String, String> sqlSetByColumn;

    @BeforeAll
    static void initTableInfo() {
        MybatisConfiguration configuration = new MybatisConfiguration();
        GlobalConfig globalConfig = new GlobalConfig();
        globalConfig.setDbConfig(new GlobalConfig.DbConfig().setUpdateStrategy(FieldStrategy.NOT_NULL));
        GlobalConfigUtils.setGlobalConfig(configuration, globalConfig);

        TableInfo tableInfo = TableInfoHelper.initTableInfo(
                new MapperBuilderAssistant(configuration, ""), ProxyRouteEntity.class);
        assertNotNull(tableInfo, "ProxyRouteEntity 的 TableInfo 没能初始化");

        sqlSetByColumn = new HashMap<>();
        for (TableFieldInfo field : tableInfo.getFieldList()) {
            sqlSetByColumn.put(field.getColumn(), field.getSqlSet("et."));
        }
        assertFalse(sqlSetByColumn.isEmpty(), "TableInfo 里没有可用的字段");
    }

    @ParameterizedTest(name = "{0} 清空后必须真的写进库")
    @ValueSource(strings = {"match_host", "upstream_url", "app_id", "required_scopes",
            "required_roles", "cookie_domain", "header_mappings"})
    @DisplayName("七个可清空列的 SET 片段不带 <if> 包裹")
    void clearableColumnsAreAlwaysWritten(String column) {
        String sqlSet = sqlSetByColumn.get(column);
        assertNotNull(sqlSet, () -> "没找到列 " + column + " 的 SET 片段，实际列有：" + sqlSetByColumn.keySet());
        assertFalse(sqlSet.contains("<if"),
                () -> "列 " + column + " 的 SET 片段仍被 <if> 包着，清空不会落库：" + sqlSet);
        assertTrue(sqlSet.contains("#{et."),
                () -> "列 " + column + " 的 SET 片段里没有参数占位：" + sqlSet);
    }

    /**
     * 判据本身的反证。没有这一条，上面七个绿可能只是「框架对所有列都不生成 {@code <if>}」——
     * 那 {@code update-strategy: not_null} 就等于没配，测试什么也没证明。
     *
     * <p>{@code name} 与 {@code session_ttl_seconds} 都是 DDL 里的 NOT NULL 列，
     * 服务侧也永远给非空值（{@code validateName} 拒绝空白，{@code validateTtl} 对 null 回落默认值），
     * 所以它们不该标 ALWAYS，也就必须还带着 {@code <if>}。</p>
     */
    @Test
    @DisplayName("反证：没标 ALWAYS 的列仍然带 <if>")
    void unannotatedColumnsKeepTheNullGuard() {
        for (String column : new String[]{"name", "session_ttl_seconds"}) {
            String sqlSet = sqlSetByColumn.get(column);
            assertNotNull(sqlSet, () -> "没找到列 " + column + " 的 SET 片段，实际列有：" + sqlSetByColumn.keySet());
            assertTrue(sqlSet.contains("<if"),
                    () -> "全局策略是 not_null，" + column + " 列却没有 <if> 包裹，本测试的判据失效：" + sqlSet);
        }
    }
}
