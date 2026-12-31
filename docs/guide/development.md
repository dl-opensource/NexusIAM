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
# 必须显式给数据库账号：application.yml 的 MYSQL_USER / MYSQL_PASSWORD 没有默认值，
# 缺失即报 Could not resolve placeholder 'MYSQL_PASSWORD'。infra 栈只创建 root 账号，
# 口令取 MYSQL_ROOT_PASSWORD（默认 nexusiam），不建独立应用账号。
MYSQL_USER=root MYSQL_PASSWORD=nexusiam mvn spring-boot:run
```

```bash
mvn test                                    # 全量单元测试
mvn -Dtest=ClassName test                   # 单个类
mvn -Dtest=ClassA,ClassB test               # 多个类用逗号，不是加号
```

工具链版本与测试选择上的坑（corepack 与 pnpm、Surefire 的分隔符）见[故障排查](../deploy/troubleshooting.md)的「开发环境」一节。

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
cd ../sdk && mvn -q test
cd ../console && corepack pnpm typecheck && corepack pnpm test && corepack pnpm build
cd ../docs-site && corepack pnpm build
```

同样的检查由 `.github/workflows/ci.yml` 在每次推送 `main` 与每个 Pull Request 上自动执行。
该工作流另外校验安装脚本语法、解析全部 Compose 与 Kubernetes 清单，并确认安装脚本用 `sed`
改写的每个键在 `deploy/.env.example` 里仍然存在——模板改了名而脚本没跟上时 `sed` 会静默失配，
只在部署出来的实例上才看得出来。

所有任务都离线完成：后端与 SDK 用 H2 内存库，前端不访问后端，因此不需要数据库实例、Redis 或任何凭据。

## 约定

| 项 | 约定 |
| --- | --- |
| 结构变更 | 改 `server/src/main/resources/db/schema/*.sql`，全部使用 `IF NOT EXISTS`；新增列会被引导程序在存量库上自动补加 |
| 不要引入迁移框架 | 期望结构以 schema 脚本为唯一真值 |
| 新增控制台路由 | 必须同时登记权限码，并绑定到内置角色或平台管理员，否则无人可见 |
| 租户隔离 | 新增查询自己带上 `tenant_id` 条件，没有全局拦截器兜底 |
| 注释语体 | 技术书面语，说明**为什么**这样实现，不复述代码在做什么，也不记录改动过程 |

## 发布镜像

镜像发布由 `.github/workflows/release.yml` 完成，**不需要本地安装 Docker**。
推送附注标签即触发，一次跑完做四件事：构建多架构镜像、推送到 Docker Hub、
确认匿名可拉、开一条 GitHub Release。

```bash
# 版本号取当前已发布标签的下一版（v1.0.3 已发布，故示例为 v1.0.4）。
# 建标签与推送必须写同一个版本：推成已存在的旧标签时，git 返回 Everything up-to-date，
# 不产生标签 push 事件，release 工作流不会运行，新版本静默漏发且没有任何报错。
git tag -a v1.0.4 -m "NexusIAM 1.0.4"
git push github v1.0.4
```

标签须推送到托管该工作流的仓库（本仓库的 remote 名为 `github`）。只推 `origin`（Codeup
私有仓）不产生任何 workflow 事件，也不会开出 Release，等于没有发布。

`release` 任务只在标签事件下运行。手动运行 workflow 是镜像重建通道（镜像被误删、
推送中断），它不会创建 Release，也不代表一次新版本发布。

发布目标只有一个仓库，组件名为 `nexusiam-<组件>`：

| 仓库 | 地址 | 凭据 |
| --- | --- | --- |
| Docker Hub | `devloom0/nexusiam-{server,console,docs}` | 两条仓库 Secrets |

### 发布顺序

一次发布按这个顺序走完，任何一步跳过都会留下不一致状态：

1. 改版本号（见下表全部六处）。
2. 把 `CHANGELOG.md` 的 `[Unreleased]` 归档成 `[X.Y.Z]` 小节 —— `release` 任务直接拿它当
   GitHub Release 的正文，没有小节就退化成自动生成。
3. 提交并推送到 `main`（Codeup）与公开分支（GitHub）。
4. 打附注标签并推送：`git tag -a vX.Y.Z -m "NexusIAM X.Y.Z" && git push github vX.Y.Z`。
5. 等流水线六个任务全绿，重点看 `verify`。
6. 有文档或站点改动时，在部署机拉新 docs 镜像并重建容器（见「文档站同步上线」）。

| 版本号位置 | 键 |
| --- | --- |
| `server/pom.xml`、`sdk/pom.xml` | `<version>` |
| `console/package.json`、`docs-site/package.json` | `"version"` |
| `deploy/k8s/30-server.yaml`、`40-console-gateway.yaml` | `app.kubernetes.io/version` 与 `image:` |
| `.github/workflows/release.yml` | `workflow_dispatch` 的 `default`（手动重建时的预填值） |
| `README.md`、`docs/deploy/*.md` 里的示例标签 | 建议同步，否则示例会指向旧版 |

`pnpm-lock.yaml` 不需要改：lockfile v9 格式不记录工程自身版本，改 `package.json` 不会让
`--frozen-lockfile` 失配。

### 不要做的三件事

| 行为 | 后果 |
| --- | --- |
| 用 `workflow_dispatch` 发新版本 | 它只重建镜像，不创建 Release，也不代表一次发布。安装脚本判定「最近一次发布」依赖 Release，缺了它用户拿到的仍是上一版配置 |
| 覆盖或重打已发布的数字标签 | 已推出去的 `1.0.4` 不能改指别的提交。镜像标签随之变动会让已经固定版本的用户拉到与标签不符的产物。要发新东西就往前递增 |
| 在本机 `docker build` + `docker push` | 推送要直连 `auth.docker.io` 与 `registry-1.docker.io`，国内网络普遍不通；加速器只帮拉取不帮推送。整条链路设计成在 CI 跑，本地不需要装 Docker |

### 首次发布前的准备

仓库 Settings → Secrets and variables → Actions → 新增两条：

| Secret | 取值 |
| --- | --- |
| `DOCKERHUB_USERNAME` | 发布账号或组织名，当前为 `devloom0` |
| `DOCKERHUB_TOKEN` | Docker Hub 账户 Security 页生成的 Access Token，权限 Read & Write |

缺少任一条时流水线在 prepare 阶段直接失败并给出提示，不会静默跳过推送。
不要用账号密码代替 Access Token：泄露后无法单独吊销，且账号开启 2FA 后密码不可用。

若希望用产品名而不是个人用户名作为命名空间，在 Docker Hub 创建一个 Organization，
然后把工作流的 `DOCKERHUB_REPO`、`deploy/.env.example` 与 `deploy/install.sh`
的默认前缀一起改掉，三处保持一致。

### 发布后必须确认的一件事

推送成功不等于公开可拉。Docker Hub 仓库若被建成 private，`docker pull` 返回
`unauthorized`，而构建日志一切正常。

`verify` 任务查的是 Docker Hub 的公开元数据接口
（`hub.docker.com/v2/repositories/<ns>/<repo>/tags/<ver>` 返回 200 即匿名可见），
它在三个 build 全部完成之后才运行。这一步失败而 build 都成功时，去 Docker Hub 仓库页面
确认可见性，不要重跑构建。

### 版本标签规则

镜像标签与 git 标签对应（去掉前缀 `v`），每次发布同时推进 `latest`。带 `-` 的
预发布版本只打版本号标签，不打 `latest`，也不动 `latest`，避免按 `latest` 拉到
测试构建；对应的 GitHub Release 会带 `--prerelease` 标记，因此
`/releases/latest` 依然指向最近一个正式版。

版本号校验允许数字、字母、点与连字符，其余字符一律拒绝——这个值会直接进镜像标签，
不能带斜杠或空白。

### 与安装脚本的约定

`deploy/install.sh` 不带 `--version` 时按 `releases/latest` → 标签列表首项的顺序解析
「最近一次发布」，再从那个标签下载 compose 与 `.env` 模板，镜像拉 `latest`。这带来两条
必须守住的约定：

1. 发布标签必须真的对应一次可用的镜像构建。标签推了但 build 失败时，`latest` 仍是上一次
   的产物，而部署文件已经指向新标签——先确认 `verify` 通过，再对外说这个版本可用。
2. 不要删除或改写已发布的 Release。它是安装脚本判定「最新」的依据。

### 发布前核对

| 项 | 检查 |
| --- | --- |
| 版本号 | `server/pom.xml`、`sdk/pom.xml`、`console/package.json`、`docs-site/package.json` 与标签一致 |
| CHANGELOG | `[Unreleased]` 已归档为本次版本小节；`release` 任务直接把它作为发布说明 |
| Kubernetes 清单 | `deploy/k8s/` 的 `app.kubernetes.io/version` 与镜像标签同步（清单刻意固定数字标签，不用 `latest`） |
| Secrets | `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` 仍有效；Access Token 到期后 prepare 阶段会直接失败 |

### 文档站同步上线

`docs/` 与 `docs-site/` 的改动要打进 docs 镜像才会对外可见，因此改了文档也必须走一次发布。
发布完成后在部署机执行：

```bash
docker compose --profile docs pull docs
docker compose --profile docs up -d docs
```

确认线上已是新版本：抓首页引用的 bundle 文件名，与本地 `docs-site/dist` 对比；
或直接检索某个只在新版出现的标题字符串是否命中。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 流程与规范 | [贡献流程](../guide/contributing.md) |
| 架构 | [系统架构](../start/architecture.md) |
| 部署与升级 | [脚本部署](../deploy/install-script.md) |
