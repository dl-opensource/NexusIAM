# syntax=docker/dockerfile:1
# 多阶段构建：Node 编译出静态产物 → nginx 以非 root 提供静态站点。
# 与 console/Dockerfile 同一模式，唯一区别是构建上下文为仓库根：
# 手册内容恢复后仍要以 ?raw 从 docs/ 打进 bundle，因此保留 context: ..
# 与下面的 COPY docs/，避免内容回归时再动 compose 与镜像。

ARG NODE_IMAGE=node:22-alpine
ARG NGINX_IMAGE=nginx:1.27-alpine

# ------------------------------------------------------------------ 构建层
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS build
WORKDIR /repo/docs-site

# corepack 按 package.json 的 packageManager 字段激活精确版本的 pnpm，
# 镜像内外同一个版本，不会出现本地与 CI 争锁文件格式的情况。
# 不设这个环境变量，corepack 首次下载 pnpm 时会交互询问并挂死构建。
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable

# 只拷贝清单：源码与文档改动不会让依赖安装这一层失效
COPY docs-site/package.json docs-site/pnpm-lock.yaml docs-site/.npmrc /repo/docs-site/
RUN --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    pnpm install --frozen-lockfile --store-dir /pnpm/store

# 站点源码。docs/ 一并拷入是为手册内容恢复后 ?raw 导入直接就位，占位期不参与构建
COPY docs/ /repo/docs/
COPY docs-site/ /repo/docs-site/
# pnpm run build = tsc --noEmit && vite build：类型检查不过就不该产出镜像
RUN pnpm run build

# ------------------------------------------------------------------ 运行层
FROM ${NGINX_IMAGE} AS runtime

ENV TZ=Asia/Shanghai

# 整份 nginx.conf 替换掉镜像自带的：容器内只提供静态资源，
# /docs/ 子路径的挂载归 deploy/nginx/nexusiam.conf 的网关
COPY docs-site/nginx.conf /etc/nginx/nginx.conf
COPY docs-site/nginx-headers.inc /etc/nginx/headers.inc
COPY --from=build /repo/docs-site/dist /usr/share/nginx/html

# conf.d 不再被 include，留着只会让人以为里面的 default.conf 还生效
RUN rm -rf /etc/nginx/conf.d

# nginx:alpine 里 nginx 用户就是 101:101，与 console 镜像保持一致；
# 绑 8080 而非 80，非 root 运行不需要 CAP_NET_BIND_SERVICE
USER 101:101

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/index.html || exit 1

# 绕开基础镜像的 /docker-entrypoint.sh：它启动时会 sed -i 改写 /etc/nginx/conf.d/default.conf
# 以补上 IPv6 监听，而只读根文件系统下写不动就直接起不来。
# IPv6 已经在自己的 nginx.conf 里用 listen [::]:8080 显式声明了。
ENTRYPOINT ["nginx", "-g", "daemon off;"]
