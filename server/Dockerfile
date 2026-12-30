# syntax=docker/dockerfile:1
# 多阶段构建：Maven 编译 → JRE 21 运行。
# 支持 linux/amd64 与 linux/arm64（鲲鹏、飞腾）；龙芯需替换为 loongnix 基础镜像。

ARG MAVEN_IMAGE=maven:3.9-eclipse-temurin-21
ARG RUNTIME_IMAGE=eclipse-temurin:21-jre

# ------------------------------------------------------------------ 构建层
# 依赖缓存靠下面那个 type=cache 挂载跨构建保留，不需要单独一个 go-offline 阶段：
# 它的产物没有任何 COPY --from 消费，却要多跑一整趟依赖解析；而且两个阶段挂同一个
# .m2 缓存又互不依赖，BuildKit 可以并发调度它们，等于两个 Maven 同时写一份本地仓库。
FROM --platform=$BUILDPLATFORM ${MAVEN_IMAGE} AS build
WORKDIR /build
# 用阿里云镜像替换默认的 Maven Central，加速国内构建
COPY settings.xml /root/.m2/settings.xml
COPY pom.xml .
COPY lombok.config .
COPY src ./src
ARG MAVEN_PROFILE=
RUN --mount=type=cache,target=/root/.m2/repository \
    mvn -B -DskipTests ${MAVEN_PROFILE:+-P${MAVEN_PROFILE}} package \
 && cp target/nexusiam-server.jar /build/app.jar

# ------------------------------------------------------------------ 运行层
FROM ${RUNTIME_IMAGE} AS runtime

# 时区与国密 Provider 依赖的 locale
ENV TZ=Asia/Shanghai \
    LANG=C.UTF-8 \
    JAVA_OPTS="-XX:MaxRAMPercentage=75 -XX:+UseG1GC -XX:+ExitOnOutOfMemoryError" \
    NEXUSIAM_DATA_DIR=/var/lib/nexusiam

# fontconfig + 一套基础字体：图形验证码用 java.awt 同步出图，而 eclipse-temurin:21-jre
# 不保证带字体。缺字体时 AWT 不报错、只画出一张纯色空白图，租户一开 enableCaptcha
# 就会全站登不进来。合并进这条 RUN 不新增层；换成 alpine 运行镜像时改为
# apk add --no-cache fontconfig ttf-dejavu。
RUN apt-get update \
 && apt-get install -y --no-install-recommends fontconfig fonts-dejavu-core \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 nexusiam \
 && useradd --system --uid 10001 --gid nexusiam --home-dir /var/lib/nexusiam --shell /usr/sbin/nologin nexusiam \
 && mkdir -p /var/lib/nexusiam/storage /var/lib/nexusiam/logs \
 && chown -R nexusiam:nexusiam /var/lib/nexusiam

WORKDIR /app
COPY --from=build --chown=nexusiam:nexusiam /build/app.jar /app/nexusiam-server.jar

USER nexusiam
EXPOSE 8080

VOLUME ["/var/lib/nexusiam"]

# 必须显式用 bash：HEALTHCHECK 的 shell 形式走 /bin/sh，而 Ubuntu 基础镜像的 sh 是 dash，
# dash 没有实现 bash 的 /dev/tcp 伪设备，探针会报
# "cannot create /dev/tcp/127.0.0.1/8080: Directory nonexistent"，容器被永久标记为 unhealthy。
# 判定看状态行而不是 grep "UP"：整体 DOWN 时响应体里各组件仍会带 "status":"UP"，那是假阳性。
# 换成 alpine / BusyBox 运行镜像时这条要改成 wget。
# start-period 给 300s（5 分钟）：运行期迁移（加列 / 回填 / 建唯一索引）跑在**端口绑定之前**，
# 迁移期间 8080 根本不监听，探针必然失败。这是有意的——宁可多等一会儿标 healthy，
# 也不让第一笔请求抢在 DDL 前面撞上 Unknown column。大库升级别把这个值调回去。
HEALTHCHECK --interval=15s --timeout=5s --start-period=300s --retries=5 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /actuator/health HTTP/1.0\\r\\n\\r\\n' >&3 && head -1 <&3 | grep -q ' 200 '"]

ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -jar /app/nexusiam-server.jar"]
