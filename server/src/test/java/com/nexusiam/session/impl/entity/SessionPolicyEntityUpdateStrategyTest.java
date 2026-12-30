package com.nexusiam.session.impl.entity;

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

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 固定会话策略的 {@code scope_id} 会被真正清空。
 *
 * <p>缺陷成因：{@code application.yml} 里全局配置为 {@code update-strategy: not_null}，
 * MyBatis-Plus 据此给每一列的 SET 子句包一层 {@code <if test="xx != null">}；
 * 而 {@code SessionPolicyService.validate} 在作用域类型是 TENANT 时执行 {@code form.setScopeId(null)}，
 * 该 null 表示「这条策略不再绑定任何应用 / 角色」。两者冲突时，
 * 把一条 APP 级策略改成 TENANT 级会返回 200，库里却留下一条
 * {@code scope_type='TENANT'} 而 {@code scope_id} 仍指向旧应用的脏行，
 * 控制台「作用域」列会同时显示两种互相矛盾的信息。</p>
 *
 * <p>处理方式是给 {@code scopeId} 标注 {@code @TableField(updateStrategy = FieldStrategy.ALWAYS)}。
 * 断言直接读 MyBatis-Plus 生成 UPDATE 时真正插值的那段 SQL 片段
 * （{@link TableFieldInfo#getSqlSet(String)}，{@code getAllSqlSet} 将其逐列拼接），
 * 因此覆盖的是生产接线本身，而不是重复声明注解：移除 {@code ALWAYS} 后，
 * 片段会重新出现 {@code <if>} 包裹，测试即失败。</p>
 *
 * <p>只有这一列需要该处理，依据是 DDL：{@code 03_mfa_session.sql} 里
 * {@code nxi_session_policy} 除两个自动填充的时间列外，唯一 {@code DEFAULT NULL} 的列就是
 * {@code scope_id}；其余列全是 {@code NOT NULL}，服务侧也不会写入 null。</p>
 *
 * <p>不需要数据库：{@code TableInfo} 是纯元数据，初始化只依赖 {@code Configuration}
 * 上挂的 {@code GlobalConfig}。此处显式把全局策略设为 {@code NOT_NULL} 与
 * {@code application.yml} 对齐，避免框架默认值变化后本测试失去判据。</p>
 */
@DisplayName("会话策略实体的 scope_id 必须无条件进入 UPDATE SET")
class SessionPolicyEntityUpdateStrategyTest {

    private static Map<String, String> sqlSetByColumn;

    @BeforeAll
    static void initTableInfo() {
        MybatisConfiguration configuration = new MybatisConfiguration();
        GlobalConfig globalConfig = new GlobalConfig();
        globalConfig.setDbConfig(new GlobalConfig.DbConfig().setUpdateStrategy(FieldStrategy.NOT_NULL));
        GlobalConfigUtils.setGlobalConfig(configuration, globalConfig);

        TableInfo tableInfo = TableInfoHelper.initTableInfo(
                new MapperBuilderAssistant(configuration, ""), SessionPolicyEntity.class);
        assertNotNull(tableInfo, "SessionPolicyEntity 的 TableInfo 没能初始化");

        sqlSetByColumn = new HashMap<>();
        for (TableFieldInfo field : tableInfo.getFieldList()) {
            sqlSetByColumn.put(field.getColumn(), field.getSqlSet("et."));
        }
        assertFalse(sqlSetByColumn.isEmpty(), "TableInfo 里没有可用的字段");
    }

    @Test
    @DisplayName("scope_id 的 SET 片段不带 <if> 包裹")
    void scopeIdIsAlwaysWritten() {
        String sqlSet = sqlSetByColumn.get("scope_id");
        assertNotNull(sqlSet, () -> "没找到 scope_id 的 SET 片段，实际列有：" + sqlSetByColumn.keySet());
        assertFalse(sqlSet.contains("<if"),
                () -> "scope_id 的 SET 片段仍被 <if> 包着，改成 TENANT 级时清不掉旧的作用域对象：" + sqlSet);
        assertTrue(sqlSet.contains("#{et."),
                () -> "scope_id 的 SET 片段里没有参数占位：" + sqlSet);
    }

    /**
     * 判据本身的反证。缺少这一条时，上面的通过结果可能只是「框架对所有列都不生成 {@code <if>}」，
     * 即 {@code update-strategy: not_null} 未生效，测试不构成证明。
     *
     * <p>这三列在 DDL 里都是 NOT NULL，服务侧也始终给非空值（{@code validate} 拒绝空白名称、
     * 归一作用域类型与状态，{@code update} 显式沿用 isDefault），因此它们不应标 ALWAYS，
     * 且必须仍带有 {@code <if>}。</p>
     */
    @Test
    @DisplayName("反证：没标 ALWAYS 的列仍然带 <if>")
    void unannotatedColumnsKeepTheNullGuard() {
        for (String column : new String[]{"name", "scope_type", "is_default"}) {
            String sqlSet = sqlSetByColumn.get(column);
            assertNotNull(sqlSet, () -> "没找到列 " + column + " 的 SET 片段，实际列有：" + sqlSetByColumn.keySet());
            assertTrue(sqlSet.contains("<if"),
                    () -> "全局策略是 not_null，" + column + " 列却没有 <if> 包裹，本测试的判据失效：" + sqlSet);
        }
    }
}
