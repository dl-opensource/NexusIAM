package com.nexusiam.sync.scim;

import com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper;
import com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper;
import com.nexusiam.identity.entity.UserEntity;
import com.nexusiam.identity.mapper.UserMapper;
import com.nexusiam.identity.service.UserService;
import com.nexusiam.identity.spi.UserWritePort;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * SCIM User 端点的读写编排。
 *
 * <p>读：{@link ScimQueryBuilder} 把 {@code filter} 翻成带租户隔离的 wrapper，
 * {@link ScimUserRenderer#report} 产出 flat report，{@link ScimProjection} 做属性投影后再
 * {@link ScimUserRenderer#document} 归位成对外文档。投影必须作用在 flat report 上——扩展属性此时
 * 平铺在顶层，{@code attributes=department} 与 {@code attributes=urn:...enterprise...:department}
 * 才能同时命中。</p>
 *
 * <p>写：一律经 {@link ScimUserRenderer#plan} 产出 {@link ScimUserRenderer.UserPlan}，再由
 * {@link UserWritePort} 落库，密码策略、生命周期状态机、审计与身份事件因此不会被绕过。端口表达
 * 不了的列（{@code extra} 报文 / avatar / gender / timezone / remark）沿用渲染器既定做法走一次
 * {@link UserMapper#updateById}；{@code hire_date} 清空因 DATE 列吃不了空串哨兵，单独下发一次
 * {@code SET hire_date = NULL}。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ScimUserService {

    private final UserMapper userMapper;
    private final UserService userService;
    private final UserWritePort userWritePort;
    private final ScimUserRenderer renderer;

    // ============================== 读 ==============================

    public Map<String, Object> list(long tenantId, ScimFilter filter, int startIndex, int count,
                             String sortBy, String sortOrder, ScimProjection.Options options,
                             String locationBase) {
        LambdaQueryWrapper<UserEntity> wrapper = ScimQueryBuilder.userWrapper(tenantId, filter);
        // 先 count（无 ORDER BY），再排序 + 分页；顺序颠倒会触发 MySQL ONLY_FULL_GROUP_BY 报错
        Long total = userMapper.selectCount(wrapper);
        long totalResults = total == null ? 0L : total;
        ScimQueryBuilder.applyUserSort(wrapper, sortBy, sortOrder);
        List<UserEntity> rows = ScimPagination.slice(userMapper, wrapper, startIndex, count);
        ScimUserRenderer.Relations relations = renderer.loadRelations(tenantId, rows);
        List<Map<String, Object>> resources = new ArrayList<>(rows.size());
        for (UserEntity user : rows) {
            Map<String, Object> report = renderer.report(user, relations, locationBase);
            resources.add(ScimUserRenderer.document(ScimProjection.apply(report, options)));
        }
        return ScimResponses.listResponse(totalResults, startIndex, resources.size(), resources);
    }

    public Map<String, Object> get(long tenantId, long id, ScimProjection.Options options, String locationBase) {
        UserEntity user = userService.requireUser(tenantId, id);
        ScimUserRenderer.Relations relations = renderer.loadRelations(tenantId, List.of(user));
        Map<String, Object> report = renderer.report(user, relations, locationBase);
        return ScimUserRenderer.document(ScimProjection.apply(report, options));
    }

    // ============================== 写 ==============================

    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> create(long tenantId, Map<String, Object> payload, String operator, String locationBase) {
        Map<String, Object> flat = ScimUserRenderer.flatten(payload);
        if (ScimGuard.asString(flat.get("userName")) == null) {
            throw ScimException.invalidValue("userName is required to create a User");
        }
        ScimUserRenderer.UserPlan plan = renderer.plan(tenantId, flat, Set.of(), null, operator);
        long id = applyPlan(tenantId, plan, operator);
        return get(tenantId, id, ScimProjection.none(), locationBase);
    }

    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> put(long tenantId, long id, Map<String, Object> payload, String operator,
                            String locationBase) {
        UserEntity current = userService.requireUser(tenantId, id);
        Map<String, Object> flat = ScimUserRenderer.flatten(payload);
        rejectUserNameChange(current, flat);
        // PUT 是全量替换：当前报文里有、请求里没有的可写路径全部记为「被删除」，触发清空哨兵
        Map<String, Object> currentReport = renderer.report(current,
                renderer.loadRelations(tenantId, List.of(current)), null);
        Set<String> removed = ScimUserRenderer.removedForPut(currentReport, flat);
        ScimUserRenderer.UserPlan plan = renderer.plan(tenantId, flat, removed, current, operator);
        applyPlan(tenantId, plan, operator);
        return get(tenantId, id, ScimProjection.none(), locationBase);
    }

    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> patch(long tenantId, long id, List<Object> operations, String operator,
                              String locationBase) {
        UserEntity current = userService.requireUser(tenantId, id);
        Map<String, Object> currentReport = renderer.report(current,
                renderer.loadRelations(tenantId, List.of(current)), null);
        ScimPatchEngine.Result result = ScimPatchEngine.applyUser(currentReport, operations);
        ScimUserRenderer.UserPlan plan = renderer.plan(tenantId, result.resource(), result.removed(),
                current, operator);
        applyPlan(tenantId, plan, operator);
        return get(tenantId, id, ScimProjection.none(), locationBase);
    }

    @Transactional(rollbackFor = Exception.class)
    public void delete(long tenantId, long id, String operator) {
        userService.requireUser(tenantId, id);
        userWritePort.softDelete(tenantId, id, "SCIM DELETE, operator: " + operator, operator);
    }

    /** 执行渲染器产出的写入计划，返回受影响的用户 id。 */
    private long applyPlan(long tenantId, ScimUserRenderer.UserPlan plan, String operator) {
        Long id = userWritePort.createOrUpdateUser(plan.upsert());
        if (id == null) {
            throw ScimException.internal("The user write port did not return an id", null);
        }
        if (plan.hasDirect()) {
            UserEntity direct = plan.direct();
            direct.setId(id);
            userMapper.updateById(direct);
        }
        if (plan.clearHireDate()) {
            // not_null 更新策略下写 null 等于不写，DATE 列必须显式 SET NULL
            userMapper.update(null, new LambdaUpdateWrapper<UserEntity>()
                    .eq(UserEntity::getId, id)
                    .eq(UserEntity::getTenantId, tenantId)
                    .set(UserEntity::getHireDate, null));
        }
        if (plan.targetStatus() != null) {
            userWritePort.changeStatus(tenantId, id, plan.targetStatus(), "SCIM active flag change", operator);
        }
        if (plan.password() != null) {
            userWritePort.resetPassword(tenantId, id, plan.password(), false, operator);
        }
        return id;
    }

    /** {@code userName} 是不可变属性，PUT 里出现且与现值不同一律 400 mutability（RFC 7644 §3.7）。 */
    private static void rejectUserNameChange(UserEntity current, Map<String, Object> flat) {
        String incoming = ScimGuard.asString(flat.get("userName"));
        if (incoming != null && !incoming.equals(current.getUsername())) {
            throw ScimException.mutability("userName is immutable and cannot be changed");
        }
    }
}
