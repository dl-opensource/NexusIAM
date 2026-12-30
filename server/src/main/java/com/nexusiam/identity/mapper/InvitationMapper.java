package com.nexusiam.identity.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.identity.entity.InvitationEntity;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import org.apache.ibatis.annotations.Update;

@Mapper
public interface InvitationMapper extends BaseMapper<InvitationEntity> {

    /**
     * 「这张邀请码此刻还能放行一次注册」的 SQL 判据，核销与列表筛选共用同一份字面量。
     *
     * <p>抄成两份的话，管理员在列表里筛「可用」看到的码，注册时可能被判无效 —— 两处条件只要差一项，
     * 偏差就只在并发或临界时刻出现，最难复现。{@code InvitationVO.unusableReasonOf} 是它的 Java 镜像，
     * 由 {@code InvitationServiceTest} 逐项对齐。</p>
     *
     * <p>{@code quota = 0} 是不限次数，那一支不判上限；{@code deleted = 0} 必须带，
     * 逻辑删除的行不该还能放行注册。</p>
     */
    String USABLE_PREDICATE = "deleted = 0 AND status = 'ACTIVE' "
            + "AND (expire_at IS NULL OR expire_at > NOW()) "
            + "AND (quota = 0 OR used_count < quota)";

    /**
     * 原子核销一次配额。照 {@code OneTimeTokenMapper.consumeAtomically} 的先例：
     * 「先查再写」在并发注册下会让一个 quota=1 的邀请码放进两个人。
     *
     * <p>不限次数时 {@code used_count} 仍自增，否则「这张不限次数的码用了多少次」永远显示 0。</p>
     *
     * <p>谓词里带 {@code tenant_id}：code 只在租户内唯一，少了它就是拿 A 租户的码
     * 核销 B 租户的配额。</p>
     */
    @Update("UPDATE nxi_invitation SET used_count = used_count + 1 "
            + "WHERE tenant_id = #{tenantId} AND code = #{code} AND " + USABLE_PREDICATE)
    int consumeAtomically(@Param("tenantId") Long tenantId, @Param("code") String code);

    /**
     * 注册后置步骤失败时归还一次配额。
     *
     * <p>只归还已核销的一次：{@code used_count > 0} 防止下溢。不设置「是否本次核销」的标记，
     * 因为调用点紧跟核销成功之后、位于同一请求内，其间不存在其它核销。</p>
     */
    @Update("UPDATE nxi_invitation SET used_count = used_count - 1 "
            + "WHERE tenant_id = #{tenantId} AND code = #{code} AND deleted = 0 AND used_count > 0")
    int releaseAtomically(@Param("tenantId") Long tenantId, @Param("code") String code);
}