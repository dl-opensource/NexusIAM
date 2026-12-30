package com.nexusiam.sync.engine;

import lombok.Data;

/**
 * 一次同步任务的计数器，字段与 {@code nxi_sync_job} 的各 *_count 列一一对应。
 */
@Data
public class SyncCounters {

    /** 从源系统读到的记录总数（含被跳过的） */
    private int total;
    private int created;
    private int updated;
    private int disabled;
    private int deleted;
    private int skipped;
    private int failed;

    public void addTotal(int delta) {
        this.total += Math.max(0, delta);
    }

    public void addSkipped(int delta) {
        this.skipped += Math.max(0, delta);
    }

    public void incCreated() {
        this.created++;
    }

    public void incUpdated() {
        this.updated++;
    }

    public void incDisabled() {
        this.disabled++;
    }

    public void incDeleted() {
        this.deleted++;
    }

    public void incSkipped() {
        this.skipped++;
    }

    public void incFailed() {
        this.failed++;
    }

    /** 组织创建 / 更新计入 updated，与用户共用同一计数列（DDL 未区分对象类型）。 */
    public void incOrgCreated() {
        this.created++;
    }

    public void incOrgUpdated() {
        this.updated++;
    }

    /**
     * 角色、权限点与角色权限关系三类授权主数据共用这两个计数，理由同组织：
     * {@code nxi_sync_job} 只有一组 *_count 列，没有对象类型维度。
     * 要区分某一轮到底同步了什么，看 {@code nxi_sync_log.object_type}。
     */
    public void incAuthorizationCreated() {
        this.created++;
    }

    public void incAuthorizationUpdated() {
        this.updated++;
    }

    public boolean hasFailures() {
        return failed > 0;
    }

    public void reset() {
        total = 0;
        created = 0;
        updated = 0;
        disabled = 0;
        deleted = 0;
        skipped = 0;
        failed = 0;
    }
}
