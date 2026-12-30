# syntax=docker/dockerfile:1
# 多阶段构建：Node 编译出静态产物 → nginx 以非 root 提供 SPA。
# 支持 linux/amd64 与 linux/arm64（鲲鹏、飞腾）；龙芯需替换为 loongnix 基础镜像。

ARG NODE_IMAGE=node:22-alpine
ARG NGINX_IMAGE=nginx:1.27-alpine

# ------------------------------------------------------------------ 构建层
# 依赖安装与编译合并在同一阶段：pnpm 的 node_modules 是指向 node_modules/.pnpm
# 的符号链接树，跨阶段 COPY --from 时链接与内容分处不同文件系统，容易断链。
# 分层缓存的收益由「先拷清单、后拷源码」保留，store 缓存由 BuildKit 挂载提供。
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS build
WORKDIR /build

# corepack 按 package.json 的 packageManager 字段激活精确版本的 pnpm，
# 镜像内外同一个版本，不会出现本地与 CI 争锁文件格式的情况。
# 不设这个环境变量，corepack 首次下载 pnpm 时会交互询问并挂死构建。
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable

# 只拷贝清单：源码改动不会让依赖安装这一层失效
COPY package.json pnpm-lock.yaml .npmrc ./
RUN --mount=type=cache,id=pnpm-store,target=/pnpm/store \
    pnpm install --frozen-lockfile --store-dir /pnpm/store

COPY . .
# pnpm run build = tsc --noEmit && vite build：类型检查不过就不该产出镜像
RUN pnpm run build

# ------------------------------------------------------------------ 运行层
FROM ${NGINX_IMAGE} AS runtime

ENV TZ=Asia/Shanghai

# 整份 nginx.conf 替换掉镜像自带的：容器内只提供静态资源与 SPA 回退，
# /api 与协议端点的转发归 deploy/nginx/nexusiam.conf 的网关
COPY nginx.conf /etc/nginx/nginx.conf
COPY nginx-headers.inc /etc/nginx/headers.inc
COPY --from=build /build/dist /usr/share/nginx/html

# conf.d 不再被 include，留着只会让人以为里面的 default.conf 还生效
RUN rm -rf /etc/nginx/conf.d

# nginx:alpine 里 nginx 用户就是 101:101，与 deploy/k8s/40-console-gateway.yaml 的
# runAsUser / runAsGroup 一致；命名空间开了 pod-security enforce=restricted，必须非 root
USER 101:101

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8080/index.html || exit 1

# 绕开基础镜像的 /docker-entrypoint.sh：它启动时会 sed -i 改写 /etc/nginx/conf.d/default.conf
# 以补上 IPv6 监听，而 k8s 那边 Pod 是 readOnlyRootFilesystem，写不动就直接起不来。
# IPv6 已经在自己的 nginx.conf 里用 listen [::]:8080 显式声明了。
ENTRYPOINT ["nginx", "-g", "daemon off;"]
