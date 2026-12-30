package com.nexusiam.notify.impl;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.baomidou.mybatisplus.core.metadata.IPage;
import com.baomidou.mybatisplus.extension.plugins.pagination.Page;
import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.notify.impl.entity.InboxMessageEntity;
import com.nexusiam.notify.impl.mapper.InboxMessageMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 站内信：写入、我的消息列表、未读计数、标记已读与删除。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class InboxService {

    public static final List<String> CATEGORIES = List.of("SYSTEM", "SECURITY", "APPROVAL", "NOTIFY");
    public static final List<String> LEVELS = List.of("INFO", "SUCCESS", "WARN", "ERROR");

    private final InboxMessageMapper inboxMapper;

    /** 写入一条站内信，返回主键。 */
    public Long write(Long tenantId, Long userId, String category, String title, String content,
                      String level, String linkUrl, String bizType, String bizId, Long sendLogId) {
        if (userId == null) {
            throw new BizException(ErrorCode.BAD_REQUEST, "站内信必须指定接收用户");
        }
        InboxMessageEntity entity = new InboxMessageEntity();
        entity.setTenantId(tenantId == null ? 0L : tenantId);
        entity.setUserId(userId);
        entity.setCategory(normalize(category, CATEGORIES, "SYSTEM"));
        entity.setTitle(title == null ? "" : truncate(title, 255));
        entity.setContent(content == null ? "" : content);
        entity.setLevel(normalize(level, LEVELS, "INFO"));
        entity.setLinkUrl(linkUrl);
        entity.setBizType(bizType);
        entity.setBizId(bizId);
        entity.setReadFlag(0);
        entity.setSendLogId(sendLogId);
        inboxMapper.insert(entity);
        return entity.getId();
    }

    /**
     * 我的消息列表。
     *
     * <p>租户一律取 {@link SecurityUtils#homeTenantId()}：站内信的键是 {@code (tenant_id, user_id)}，
     * {@code user_id} 为主体本人，租户必须为主体自身的租户。跟随平台管理员的租户切换会使
     * 列表按 B 读取、全部已读按 B 更新、角标按全租户统计三种口径同时生效。</p>
     */
    public PageResult<InboxMessageEntity> myList(Long userId, String category, Boolean unread, PageQuery query) {
        LambdaQueryWrapper<InboxMessageEntity> wrapper = new LambdaQueryWrapper<InboxMessageEntity>()
                .eq(InboxMessageEntity::getUserId, userId)
                .eq(InboxMessageEntity::getTenantId, SecurityUtils.homeTenantId())
                .eq(category != null && !category.isBlank(), InboxMessageEntity::getCategory, category)
                .eq(unread != null && unread, InboxMessageEntity::getReadFlag, 0)
                .orderByDesc(InboxMessageEntity::getId);
        if (query.getKeyword() != null) {
            wrapper.and(w -> w.like(InboxMessageEntity::getTitle, query.getKeyword())
                    .or().like(InboxMessageEntity::getContent, query.getKeyword()));
        }
        IPage<InboxMessageEntity> page = inboxMapper.selectPage(
                Page.of(query.getPageNum(), query.getPageSize()), wrapper);
        return PageResult.of(page.getRecords(), page.getTotal(), page.getCurrent(), page.getSize());
    }

    public long unreadCount(Long userId) {
        // 必须与 myList / markAllRead 同口径：仅统计归属租户，否则切换租户后
        // 角标有数字、列表为空、全部已读不改变任何记录
        return inboxMapper.countUnread(userId, SecurityUtils.homeTenantId());
    }

    @Transactional
    public void markRead(Long userId, Long id) {
        InboxMessageEntity entity = requireOwn(userId, id);
        if (entity.getReadFlag() != null && entity.getReadFlag() == 1) {
            return;
        }
        inboxMapper.update(null, new LambdaUpdateWrapper<InboxMessageEntity>()
                .eq(InboxMessageEntity::getId, id)
                .set(InboxMessageEntity::getReadFlag, 1)
                .set(InboxMessageEntity::getReadAt, LocalDateTime.now()));
    }

    @Transactional
    public int markAllRead(Long userId, String category) {
        return inboxMapper.update(null, new LambdaUpdateWrapper<InboxMessageEntity>()
                .eq(InboxMessageEntity::getUserId, userId)
                .eq(InboxMessageEntity::getTenantId, SecurityUtils.homeTenantId())
                .eq(InboxMessageEntity::getReadFlag, 0)
                .eq(category != null && !category.isBlank(), InboxMessageEntity::getCategory, category)
                .set(InboxMessageEntity::getReadFlag, 1)
                .set(InboxMessageEntity::getReadAt, LocalDateTime.now()));
    }

    @Transactional
    public void delete(Long userId, Long id) {
        requireOwn(userId, id);
        inboxMapper.deleteById(id);
    }

    @Transactional
    public int deleteAllRead(Long userId) {
        return inboxMapper.delete(new LambdaQueryWrapper<InboxMessageEntity>()
                .eq(InboxMessageEntity::getUserId, userId)
                .eq(InboxMessageEntity::getTenantId, SecurityUtils.homeTenantId())
                .eq(InboxMessageEntity::getReadFlag, 1));
    }

    public InboxMessageEntity requireOwn(Long userId, Long id) {
        InboxMessageEntity entity = inboxMapper.selectById(id);
        if (entity == null || !entity.getUserId().equals(userId)) {
            throw new BizException(ErrorCode.NOT_FOUND, "站内信不存在");
        }
        return entity;
    }

    private static String normalize(String value, List<String> allowed, String fallback) {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        String upper = value.trim().toUpperCase();
        return allowed.contains(upper) ? upper : fallback;
    }

    private static String truncate(String value, int max) {
        return value.length() <= max ? value : value.substring(0, max);
    }
}
