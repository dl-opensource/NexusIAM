package com.nexusiam.ueba.entity;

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
 * 断言告警规则「留空 = 清空」这六列确实会被写进 UPDATE 语句。
 *
 * <p>缺陷形态：{@code application.yml} 里全局配的是 {@code update-strategy: not_null}，
 * MyBatis-Plus 据此给每一列的 SET 子句包一层 {@code <if test="xx != null">}；
 * 而 {@code AlertRuleService.apply} 用 null 表达「管理员清空了该字段」
 * （{@code AlertRuleVO.join/joinLongs} 收到空集合即返回 null）。两者冲突时，
 * 界面上删除全部收件人再保存会得到一次 200，库里的旧值保持不变，
 * 规则继续按旧名单发告警，且没有任何位置能体现本次编辑未生效。</p>
 *
 * <p>处置方式是给这六列标 {@code @TableField(updateStrategy = FieldStrategy.ALWAYS)}。
 * 断言直接读 MyBatis-Plus 生成 UPDATE 时实际插值的那段 SQL 片段
 * （{@link TableFieldInfo#getSqlSet(String)}，{@code getAllSqlSet} 即把它逐列拼接），
 * 因此验证的是生产接线本身，而不是重复声明注解：移除任何一个 {@code ALWAYS}，
 * 对应列的片段会立刻重新出现 {@code <if>} 包裹，测试即失败。</p>
 *
 * <p>不需要数据库：{@code TableInfo} 是纯元数据，初始化只依赖 {@code Configuration}
 * 上挂的 {@code GlobalConfig}。这里显式把全局策略设成 {@code NOT_NULL} 与
 * {@code application.yml} 对齐，避免框架默认值变更后本测试失去判据。</p>
 */
@DisplayName("告警规则实体的可清空列必须无条件进入 UPDATE SET")
class AlertRuleEntityUpdateStrategyTest {

    private static Map<String, String> sqlSetByColumn;

    @BeforeAll
    static void initTableInfo() {
        MybatisConfiguration configuration = new MybatisConfiguration();
        GlobalConfig globalConfig = new GlobalConfig();
        globalConfig.setDbConfig(new GlobalConfig.DbConfig().setUpdateStrategy(FieldStrategy.NOT_NULL));
        GlobalConfigUtils.setGlobalConfig(configuration, globalConfig);

        TableInfo tableInfo = TableInfoHelper.initTableInfo(
                new MapperBuilderAssistant(configuration, ""), AlertRuleEntity.class);
        assertNotNull(tableInfo, "AlertRuleEntity 的 TableInfo 没能初始化");

        sqlSetByColumn = new HashMap<>();
        for (TableFieldInfo field : tableInfo.getFieldList()) {
            sqlSetByColumn.put(field.getColumn(), field.getSqlSet("et."));
        }
        assertFalse(sqlSetByColumn.isEmpty(), "TableInfo 里没有可用的字段");
    }

    @ParameterizedTest(name = "{0} 清空后必须真的写进库")
    @ValueSource(strings = {"description", "condition_expr", "threshold",
            "notify_user_ids", "notify_role_codes", "webhook_id"})
    @DisplayName("六个可清空列的 SET 片段不带 <if> 包裹")
    void clearableColumnsAreAlwaysWritten(String column) {
        String sqlSet = sqlSetByColumn.get(column);
        assertNotNull(sqlSet, () -> "没找到列 " + column + " 的 SET 片段，实际列有：" + sqlSetByColumn.keySet());
        assertFalse(sqlSet.contains("<if"),
                () -> "列 " + column + " 的 SET 片段仍被 <if> 包着，清空不会落库：" + sqlSet);
        assertTrue(sqlSet.contains("#{et."),
                () -> "列 " + column + " 的 SET 片段里没有参数占位：" + sqlSet);
    }

    /**
     * 判据本身的反证。没有这一条，上面六个绿可能只是「框架对所有列都不生成 {@code <if>}」——
     * 那 {@code update-strategy: not_null} 就等于没配，测试什么也没证明。
     */
    @Test
    @DisplayName("反证：没标 ALWAYS 的列仍然带 <if>")
    void unannotatedColumnsKeepTheNullGuard() {
        String code = sqlSetByColumn.get("code");
        assertNotNull(code, () -> "没找到 code 列的 SET 片段，实际列有：" + sqlSetByColumn.keySet());
        assertTrue(code.contains("<if"),
                () -> "全局策略是 not_null，code 列却没有 <if> 包裹，本测试的判据失效：" + code);
    }
}
