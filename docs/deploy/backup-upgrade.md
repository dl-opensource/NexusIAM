# 备份、升级与回滚

## 备份范围

三样东西缺一不可，只备份数据库等于没备份。

| 对象 | 位置 | 缺失后果 |
| --- | --- | --- |
| MySQL | `nexusiam-mysql-data` 卷 / 外部实例 | 全部业务数据丢失 |
| **KEK** | `nexusiam-data` 卷内 `kek.bin`，或环境变量 `NEXUSIAM_MASTER_KEY` | 所有加密列永久无法解密：签名私钥、TOTP 密钥、服务账号密钥、通道凭据、上游配置、租户联系人 |
| 上传文件 | `nexusiam-data` 卷内存储目录，或对象存储桶 | 头像、品牌素材、分栏背景丢失 |

Redis 不需要备份：会话、限流计数与缓存都是可重建状态。恢复后所有用户需重新登录，这是预期行为。

## 备份命令

```bash
# 数据库
docker exec nexusiam-mysql sh -c \
  'exec mysqldump -uroot -p"$MYSQL_ROOT_PASSWORD" --single-transaction --routines nexusiam' \
  | gzip > backup-$(date +%F).sql.gz

# KEK 与上传文件（容器内路径）
docker run --rm -v nexusiam-data:/data -v "$PWD":/out alpine \
  tar czf /out/kek-and-storage-$(date +%F).tar.gz -C /data .
```

> [!CAUTION]
> KEK 备份文件等同于全部加密数据的明文钥匙，必须存放在与数据库备份**不同**的权限域里（独立的密钥管理服务或离线介质）。把两者放在同一个对象存储桶、同一套凭据下，等于把保险箱钥匙贴在箱门上。

## 恢复

```bash
# 1. 先恢复卷：KEK 必须在数据之前就位
docker run --rm -v nexusiam-data:/data -v "$PWD":/in alpine \
  tar xzf /in/kek-and-storage.tar.gz -C /data

# 2. 恢复数据库
gunzip -c backup.sql.gz | docker exec -i nexusiam-mysql sh -c \
  'exec mysql -uroot -p"$MYSQL_ROOT_PASSWORD" nexusiam'

# 3. 启动
docker compose -f docker-compose.yml up -d
```

若 `kek.bin` 丢失且没有备份，恢复流程无法完成——不要试图用新生成的 KEK 替换：新密钥解不开旧密文。此时唯一出路是接受加密列失效，重建受影响配置（签名密钥、通道凭据、上游配置可以重配，用户 TOTP 需全部重新绑定）。

## 升级

```bash
docker compose -f docker-compose.yml pull          # 或重建本地镜像
docker compose -f docker-compose.yml up -d
```

数据库结构随进程启动自动对齐：建表脚本全部使用 `IF NOT EXISTS`，缺失的列由引导程序补加。

### 升级前的三项核对

1. **应用开通开关**：`provisioning_enabled` 列在旧版本已存在但没有消费方，升级后所有已启用同步的应用会立即开始推送。先执行核对查询，确认目标地址正确。
2. **镜像标签策略**：模板默认 `latest`，它没有回退点。升级前把 `.env` 的三个 `*_IMAGE` 固定到具体版本，确认无误后再推进下一个版本，这样任何一次滚动出问题都能指回上一版标签。
3. **备份**：升级前做一次完整备份，包括 KEK。

### 回滚

```bash
docker compose -f docker-compose.yml up -d --force-recreate server   # 指回旧标签
```

结构对齐是**只增不减**的：新版本补加的列在回滚后仍然存在，旧版本忽略它们，因此回滚安全。反过来（在新结构上写入数据后回滚）不会丢数据，但依赖新列的功能在旧版本中不可用。

## 审计日志的容量

审计表是追加写，平台不提供留存清理配置——应用删行会让验真从断点起整体失败。数据量增长由数据库侧治理：

```sql
-- 按月分区，历史分区导出后 DROP，不会破坏链的连续性判定
ALTER TABLE nxi_audit_log PARTITION BY RANGE (TO_DAYS(created_at)) (...);
```

分区表仍保留全部行，验真时按租户序号扫描；`DROP PARTITION` 之后该段无法再验真，这是容量与可证明范围之间的取舍，需要按合规要求决定保留多久。

其它可清理的数据（令牌事件、非人类身份用量与调用日志、会话镜像）都有各自的保留期配置与清理任务，不影响审计链。

## 相关文档

| 主题 | 文档 |
| --- | --- |
| 密钥层次 | [安全模型](../security/model.md) |
| 审计链实现 | [审计链与取证](../security/audit-chain.md) |
