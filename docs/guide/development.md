# 源码构建与本地开发

## 仓库结构

| 目录 | 内容 |
| --- | --- |
| `server/` | Spring Boot 3.3 / Java 21 后端 |
| `sdk/` | 开放 API 的 Java 客户端 |
| `console/` | 控制台与门户（React 18 + Ant Design 6 + Vite） |
| `docs-site/` | 文档站 |
| `docs/` | 文档正文与图片（GitHub 可直接浏览，文档站构建期读入） |
| `deploy/` | compose、Kubernetes 清单、网关配置与环境变量模板 |

## 环境

| 工具 | 版本 |
| --- | --- |
| JDK | 21 |
| Maven | 3.9+ |
| Node.js | 22.18 以上 |
| pnpm | 通过 `corepack` 激活，仓库的 `packageManager` 字段锁定版本 |
| Docker | 用于起数据层 |

前端必须用 `corepack pnpm`。直接敲 `pnpm` 若本地版本不符会报 `ERR_PNPM_UNSUPPORTED_ENGINE`。

## 后端

```bash
cd server
docker compose -f ../deploy/docker-compose-infra.yml up -d
mvn spring-boot:run
```

```bash
mvn test                                    # 全量单元测试
mvn -Dtest=ClassName test                   # 单个类
mvn -Dtest=ClassA,ClassB test               # 多个类用逗号，不是加号
```

## SDK

```bash
cd sdk && mvn install
```

契约防漂移测试会校验出厂接口清单、字段名与模型结构。

## 前端

```bash
cd console
corepack pnpm install
corepack pnpm dev          # 默认代理到 127.0.0.1:8080
corepack pnpm build
corepack pnpm test
corepack pnpm typecheck
```

代理目标可用 `NEXUSIAM_BACKEND` 覆盖。开发期走代理是为了让浏览器视角同源，顺带让 CSRF Token 的 Cookie 能被正常读取。

## 文档站

```bash
cd docs-site
corepack pnpm install
corepack pnpm dev          # 端口 5174
corepack pnpm build
```

正文在仓库根 `docs/`，通过构建期的原始导入打进产物，因此站点与仓库共用同一份 Markdown。目录与排序在 `docs-site/src/manifest.ts` 中定义。

新增文档页的三步：

1. 在 `docs/<分组>/<页面>.md` 写正文，一级标题即页面标题。
2. 在 `manifest.ts` 对应分组里加一条 `{ path, title }`。
3. 图片放 `docs/img/`，正文用相对路径 `../img/xxx.png` 引用。

## 提交前检查

```bash
cd server && mvn -q test
cd ../console && corepack pnpm typecheck && corepack pnpm test && corepack pnpm build
cd ../docs-site && corepack pnpm build
```

## 约定

| 项 | 约定 |
| --- | --- |
| 结构变更 | 改 `server/src/main/resources/db/schema/*.sql`，全部使用 `IF NOT EXISTS`；新增列会被引导程序在存量库上自动补加 |
| 不要引入迁移框架 | 期望结构以 schema 脚本为唯一真值 |
| 新增控制台路由 | 必须同时登记权限码，并绑定到内置角色或平台管理员，否则无人可见 |
| 租户隔离 | 新增查询自己带上 `tenant_id` 条件，没有全局拦截器兜底 |
| 注释语体 | 技术书面语，说明**为什么**这样实现，不复述代码在做什么，也不记录改动过程 |

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 流程与规范 | [贡献流程](../guide/contributing.md) |
| 架构 | [系统架构](../start/architecture.md) |
