package com.nexusiam.notify.impl;

import com.nexusiam.common.api.PageQuery;
import com.nexusiam.common.api.PageResult;
import com.nexusiam.common.api.R;
import com.nexusiam.common.security.SecurityUtils;
import com.nexusiam.notify.impl.entity.InboxMessageEntity;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@Tag(name = "站内信", description = "我的消息、未读计数、标记已读与删除")
@RestController
@RequestMapping("/api/v1/inbox")
@RequiredArgsConstructor
public class InboxController {

    private final InboxService inboxService;

    @Operation(summary = "我的站内信列表")
    @GetMapping("/messages")
    public R<PageResult<InboxMessageEntity>> myMessages(@RequestParam(required = false) String category,
                                                        @RequestParam(required = false) Boolean unread,
                                                        PageQuery query) {
        return R.ok(inboxService.myList(SecurityUtils.currentUserId(), category, unread, query));
    }

    @Operation(summary = "未读数量")
    @GetMapping("/unread-count")
    public R<Map<String, Object>> unreadCount() {
        return R.ok(Map.of("unread", inboxService.unreadCount(SecurityUtils.currentUserId())));
    }

    @Operation(summary = "分类列表")
    @GetMapping("/categories")
    public R<List<String>> categories() {
        return R.ok(InboxService.CATEGORIES);
    }

    @Operation(summary = "标记单条已读")
    @PostMapping("/messages/{id}/read")
    public R<Void> markRead(@PathVariable Long id) {
        inboxService.markRead(SecurityUtils.currentUserId(), id);
        return R.ok();
    }

    @Operation(summary = "全部标记已读")
    @PostMapping("/read-all")
    public R<Integer> markAllRead(@RequestParam(required = false) String category) {
        return R.ok(inboxService.markAllRead(SecurityUtils.currentUserId(), category));
    }

    @Operation(summary = "删除站内信")
    @DeleteMapping("/messages/{id}")
    public R<Void> delete(@PathVariable Long id) {
        inboxService.delete(SecurityUtils.currentUserId(), id);
        return R.ok();
    }

    @Operation(summary = "清空已读消息")
    @DeleteMapping("/read")
    public R<Integer> deleteRead() {
        return R.ok(inboxService.deleteAllRead(SecurityUtils.currentUserId()));
    }
}
