package com.nexusiam.openapi.support;

import com.nexusiam.common.api.PageResult;
import com.nexusiam.identity.dto.OrgVO;
import com.nexusiam.identity.dto.TenantVO;
import com.nexusiam.identity.dto.UserGroupVO;
import com.nexusiam.identity.dto.UserVO;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * 开放 API 出口的联系方式脱敏。
 *
 * <p>对外契约为联系方式强制脱敏，请求中写 {@code unmasked=true} 也不生效。
 * {@code unmasked=false} 仅脱敏自定义属性中 {@code masked=1} 的字段，不覆盖 {@code email} 与
 * {@code mobile} 两列，因此该契约必须由出口层实现。本类固化以下约束：</p>
 *
 * <ol>
 *   <li>分页、集合、Map 三种外层结构都会走到用户对象；</li>
 *   <li>用户组成员（{@code MemberVO}）带 email，是另一条需覆盖的路径；</li>
 *   <li>租户联系人（{@code TenantVO}）与组织联系方式（{@code OrgVO}，含 {@code children}）同样需脱敏；</li>
 *   <li>仅处理联系方式，{@code username / realName / employeeNo} 不得修改，
 *       脱敏这些字段会使目录同步无法对齐人员身份。</li>
 * </ol>
 */
class OpenApiContactMaskerTest {

    private final OpenApiContactMasker masker = new OpenApiContactMasker();

    @Test
    @DisplayName("分页中的用户：email 与 mobile 均被脱敏，其余身份字段原样保留")
    void usersInAPageAreMasked() {
        UserVO user = user("zhangsan@example.com", "13812341234");
        PageResult<UserVO> page = PageResult.of(List.of(user), 1, 1, 20);

        masker.mask(page);

        assertEquals("z***@example.com", user.getEmail());
        assertEquals("138****1234", user.getMobile());
        assertEquals("zhangsan", user.getUsername(), "用户名是目录同步的对接键，不得脱敏");
        assertEquals("张三", user.getRealName());
        assertEquals("E1001", user.getEmployeeNo());
    }

    @Test
    @DisplayName("装在 Map 中再套一层集合的用户同样被脱敏：新增端点不因外层结构不同而遗漏")
    void usersNestedInMapAndCollectionAreMasked() {
        UserVO single = user("lisi@example.com", "13900001111");
        UserVO inList = user("wangwu@example.com", "13700002222");
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("owner", single);
        result.put("members", List.of(inList));

        masker.mask(result);

        assertEquals("l***@example.com", single.getEmail());
        assertEquals("139****1111", single.getMobile());
        assertEquals("w***@example.com", inList.getEmail());
        assertEquals("137****2222", inList.getMobile());
    }

    @Test
    @DisplayName("用户组成员带 email，是另一条需覆盖的路径")
    void groupMemberEmailIsMasked() {
        UserGroupVO.MemberVO member = new UserGroupVO.MemberVO();
        member.setEmail("zhaoliu@example.com");
        member.setUsername("zhaoliu");

        masker.mask(List.of(member));

        assertEquals("z***@example.com", member.getEmail());
        assertEquals("zhaoliu", member.getUsername());
    }

    @Test
    @DisplayName("无联系方式时保持空值：填入占位串会使调用方误认为该用户有邮箱")
    void missingContactStaysNull() {
        UserVO user = user(null, null);

        masker.mask(user);

        assertNull(user.getEmail());
        assertNull(user.getMobile());
    }

    @Test
    @DisplayName("写回执这类没有用户对象的 Map 不受影响")
    void ackMapsAreUntouched() {
        Map<String, Object> ack = new LinkedHashMap<>();
        ack.put("id", 7L);
        ack.put("deleted", true);

        masker.mask(ack);

        assertEquals(7L, ack.get("id"));
        assertEquals(true, ack.get("deleted"));
        assertEquals(2, ack.size(), "不得向回执中追加字段");
    }

    @Test
    @DisplayName("租户联系人不得返回明文：库中加密存放，平台级应用可一次取得全部租户")
    void tenantContactIsMasked() {
        TenantVO tenant = new TenantVO();
        tenant.setCode("acme");
        tenant.setName("安宁公司");
        tenant.setContactEmail("ops@acme.com");
        tenant.setContactPhone("021-88776655");

        masker.mask(PageResult.of(List.of(tenant), 1, 1, 20));

        assertEquals("o***@acme.com", tenant.getContactEmail());
        assertEquals("021****6655", tenant.getContactPhone(), "固话同样需脱敏：maskAuto 支持非手机号格式");
        assertEquals("acme", tenant.getCode(), "编码是租户的对接键，不得脱敏");
        assertEquals("安宁公司", tenant.getName());
    }

    @Test
    @DisplayName("组织树的每一层都被脱敏：org.tree 一次返回整棵树")
    void orgTreeIsMaskedAtEveryLevel() {
        OrgVO root = org("hq@acme.com", "13800001111");
        OrgVO child = org("sales@acme.com", "13800002222");
        OrgVO grandChild = org("team@acme.com", "13800003333");
        child.getChildren().add(grandChild);
        root.getChildren().add(child);

        masker.mask(List.of(root));

        assertEquals("h***@acme.com", root.getEmail());
        assertEquals("s***@acme.com", child.getEmail(), "仅脱敏根节点不足：子节点包含大量联系方式");
        assertEquals("t***@acme.com", grandChild.getEmail());
        assertEquals("hq", root.getCode());
    }

    private static OrgVO org(String email, String phone) {
        OrgVO org = new OrgVO();
        org.setId(1L);
        org.setCode("hq");
        org.setName("总部");
        org.setEmail(email);
        org.setPhone(phone);
        return org;
    }

    private static UserVO user(String email, String mobile) {
        UserVO user = new UserVO();
        user.setId(1L);
        user.setUsername("zhangsan");
        user.setRealName("张三");
        user.setEmployeeNo("E1001");
        user.setEmail(email);
        user.setMobile(mobile);
        return user;
    }
}
