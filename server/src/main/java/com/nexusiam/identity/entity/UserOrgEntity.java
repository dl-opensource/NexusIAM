package com.nexusiam.identity.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_user_org")
public class UserOrgEntity {

    @TableId(type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private Long userId;
    private Long orgId;
    private Integer primaryFlag;

    /**
     * 归属来源：{@code MANUAL} / {@code SYNC:{idSourceId}} / {@code FEDERATION:{idpId}}。
     *
     * <p>写入方见 {@code UserService.bindOrgs} 与 {@code alignOrgsOfOrigin}：自动对齐只能改
     * 与自己同源的那批行，拿这一列做分域是「同步 / 手工 / 登录」三条链路不互相删对方数据的
     * 唯一依据。列默认 {@code 'MANUAL'}，因此存量行与没有显式传来源的写入都落在人工维护域。</p>
     */
    private String origin;

    private String jobTitle;
    private Integer sortNo;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}
