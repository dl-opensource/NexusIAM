package com.nexusiam.testsupport;

import javax.sql.DataSource;
import java.io.PrintWriter;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.util.logging.Logger;

/**
 * 测试内置库的 SQL 方言适配层：将 {@link H2MySqlDialect} 的改写应用于连接。
 *
 * <p>包装 {@code DataSource} 而非修改 mapper 的原因：{@code DATE_ADD(...)} 既出现在 MyBatis 注解中，
 * 也出现在 MyBatis-Plus 的 {@code apply(...)} 片段中，还可能出现在 {@code JdbcTemplate} 的 SQL 中；
 * 只有所有 SQL 必经的单一位置能一次覆盖全部三类调用方，该位置即 {@code prepareStatement}。</p>
 *
 * <p>仅改写 {@code prepareStatement}/{@code prepareCall}/{@code nativeSQL} 的 SQL 入参，
 * 其余调用（含 {@code createStatement}、元数据、事务）原样透传，因此对 HikariCP 与
 * MyBatis 的 Spring 事务同步不产生额外行为。生产环境不使用本类。</p>
 */
final class H2MySqlDialectDataSource implements DataSource, AutoCloseable {

    private final DataSource delegate;

    H2MySqlDialectDataSource(DataSource delegate) {
        this.delegate = delegate;
    }

    @Override
    public Connection getConnection() throws SQLException {
        return wrap(delegate.getConnection());
    }

    @Override
    public Connection getConnection(String username, String password) throws SQLException {
        return wrap(delegate.getConnection(username, password));
    }

    @Override
    public PrintWriter getLogWriter() throws SQLException {
        return delegate.getLogWriter();
    }

    @Override
    public void setLogWriter(PrintWriter out) throws SQLException {
        delegate.setLogWriter(out);
    }

    @Override
    public void setLoginTimeout(int seconds) throws SQLException {
        delegate.setLoginTimeout(seconds);
    }

    @Override
    public int getLoginTimeout() throws SQLException {
        return delegate.getLoginTimeout();
    }

    @Override
    public Logger getParentLogger() throws SQLFeatureNotSupportedException {
        return delegate.getParentLogger();
    }

    @Override
    public <T> T unwrap(Class<T> iface) throws SQLException {
        return delegate.unwrap(iface);
    }

    @Override
    public boolean isWrapperFor(Class<?> iface) throws SQLException {
        return delegate.isWrapperFor(iface);
    }

    @Override
    public void close() throws Exception {
        if (delegate instanceof AutoCloseable closeable) {
            closeable.close();
        }
    }

    private Connection wrap(Connection connection) {
        return (Connection) Proxy.newProxyInstance(Connection.class.getClassLoader(),
                new Class<?>[]{Connection.class},
                (self, method, args) -> {
                    String name = method.getName();
                    if (args != null && args.length > 0 && args[0] instanceof String sql
                            && (name.startsWith("prepareStatement") || name.startsWith("prepareCall")
                            || name.equals("nativeSQL"))) {
                        args[0] = H2MySqlDialect.rewrite(sql);
                    }
                    if ("equals".equals(name)) {
                        return self == args[0];
                    }
                    if ("hashCode".equals(name)) {
                        return System.identityHashCode(self);
                    }
                    if ("toString".equals(name)) {
                        return "h2-mysql-dialect(" + connection + ")";
                    }
                    try {
                        return method.invoke(connection, args);
                    } catch (InvocationTargetException e) {
                        // 把驱动抛的检查异常原样还回去，否则 MyBatis 的错误分类会全变成 InvocationTargetException
                        throw e.getCause() == null ? e : e.getCause();
                    }
                });
    }
}
