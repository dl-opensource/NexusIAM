package com.nexusiam.openapi.support;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.identity.dto.OrgVO;
import com.nexusiam.identity.dto.TenantVO;
import com.nexusiam.identity.dto.UserGroupVO;
import com.nexusiam.identity.dto.UserVO;
import com.nexusiam.identity.support.MaskingUtils;
import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.Map;

/**
 * 开放 API 的联系方式强制脱敏（{@code email} / {@code mobile}）。
 *
 * <p>对外契约为联系方式强制脱敏，请求中写 {@code unmasked=true} 也不生效。
 * {@code unmasked=false} 仅作用于<b>自定义属性中 {@code masked=1} 的字段</b>，
 * 不覆盖 {@code nxi_user.email} 与 {@code nxi_user.mobile} 两列，因此
 * {@code GET /open/v1/users}、{@code GET /open/v1/users/{id}}、
 * {@code GET /open/v1/directory/users} 与 {@code GET /open/v1/groups/{id}/members}
 * 都需在此强制脱敏：这些路径的主体是应用，无法记录查看者身份。</p>
 *
 * <h2>放在调度层而非 UserService 的原因</h2>
 *
 * <p>控制台与开放 API 共用同一批 Service，而控制台<b>必须</b>看到原文（管理员需联系用户）。
 * 在 Service 层脱敏需增加一个区分是否开放 API 的开关，会把调用方身份引入领域逻辑；
 * 返回前的统一改写只影响 {@code /open/v1/**} 这一条出口，控制台行为不变。</p>
 *
 * <p>与 {@link TenantCodeStamper} 位置与原因相同：<b>对外契约的差异收敛在出口处</b>。</p>
 *
 * <h2>按类型递归而非按端点逐个修改的原因</h2>
 *
 * <p>出厂操作有 48 条，另有自定义接口机制可将任意出厂操作重新暴露。
 * 逐条修改易遗漏（如 {@code groups/{id}/members}），遗漏的形态是<b>静默泄明文</b>：
 * 接口返回 200、字段有值，只有对比数据库才能识别返回的是原文。
 * 按类型遍历分页 / 集合 / Map，新增端点只要返回这两个类型即自动覆盖。</p>
 *
 * <p>范围仅限联系方式：{@code username}、{@code displayName}、{@code realName}、
 * {@code employeeNo} 均不脱敏，目录同步与业务系统依赖这些字段对齐人员身份，
 * 脱敏会使开放 API 不可用，且它们本身不是凭据也不是联系方式。</p>
 *
 * <h2>已覆盖的类型</h2>
 *
 * <p>{@code UserVO}（email/mobile）、{@code UserGroupVO.MemberVO}（email）、
 * {@code TenantVO}（contactEmail/contactPhone，<b>库中加密存放、{@code toVO} 解密后为明文</b>，
 * 平台级应用的 {@code tenant.list} 与 {@code directory.tenant.list} 可一次取得全部租户）、
 * 以及 {@code OrgVO}（phone/email，含 {@code children} 递归）。</p>
 *
 * <p>新增带联系方式的出参类型时，必须在此处增加一条分支：按类型递归只覆盖已识别的类型，
 * 遗漏的形态同样是<b>静默泄明文</b>。</p>
 */
@Component
public class OpenApiContactMasker {

    /** 就地脱敏，返回同一个对象，便于嵌入 {@code R.ok(...)}。 */
    public Object mask(Object result) {
        maskInto(result);
        return result;
    }

    private void maskInto(Object value) {
        if (value == null) {
            return;
        }
        if (value instanceof PageResult<?> page) {
            maskInto(page.getRecords());
            return;
        }
        if (value instanceof Collection<?> items) {
            items.forEach(this::maskInto);
            return;
        }
        if (value instanceof Map<?, ?> map) {
            // 例如查询角色权限把 List 装在 Map 里；写回执的 Map 中没有用户对象，遍历不会误改
            map.values().forEach(this::maskInto);
            return;
        }
        if (value instanceof UserVO user) {
            user.setEmail(MaskingUtils.maskEmail(user.getEmail()));
            user.setMobile(MaskingUtils.maskMobile(user.getMobile()));
            return;
        }
        if (value instanceof UserGroupVO.MemberVO member) {
            // 组成员列表是另一条需覆盖的路径：其带 email 但不带 mobile
            member.setEmail(MaskingUtils.maskEmail(member.getEmail()));
            return;
        }
        if (value instanceof TenantVO tenant) {
            // 这两列在库中<b>加密存放</b>，TenantService.toVO 解密后才装入 VO。
            // 持有 {@code tenant:read} 的平台级应用可一次性取得<b>全部</b>租户的联系人邮箱与
            // 电话，因此出口必须脱敏：存储侧已按敏感数据处理，出口返回原文与之矛盾。
            tenant.setContactEmail(MaskingUtils.maskEmail(tenant.getContactEmail()));
            tenant.setContactPhone(MaskingUtils.maskAuto(tenant.getContactPhone()));
            return;
        }
        if (value instanceof OrgVO org) {
            // 组织联系方式同样属于联系方式；目录同步按 orgId/parentOrgId/name/code 对齐，不依赖这两列
            org.setEmail(MaskingUtils.maskEmail(org.getEmail()));
            org.setPhone(MaskingUtils.maskAuto(org.getPhone()));
            // 树形查询把子节点装在 children 里：不递归则只脱敏根层，
            // 而 {@code org.tree} 一次返回整棵树
            org.getChildren().forEach(this::maskInto);
        }
    }
}
