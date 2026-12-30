package com.nexusiam.identity.entity;

import com.baomidou.mybatisplus.annotation.FieldFill;
import com.baomidou.mybatisplus.annotation.IdType;
import com.baomidou.mybatisplus.annotation.TableField;
import com.baomidou.mybatisplus.annotation.TableId;
import com.baomidou.mybatisplus.annotation.TableName;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@TableName("nxi_one_time_token")
public class OneTimeTokenEntity {

    @TableId(type = IdType.AUTO)
    private Long id;

    private Long tenantId;
    private String tokenHash;
    private String tokenType;
    private Long userId;
    private String target;
    private String channel;
    private String payload;
    private Integer maxUses;
    private Integer usedCount;
    private LocalDateTime consumedAt;
    private LocalDateTime expireAt;
    private String ip;

    @TableField(fill = FieldFill.INSERT)
    private LocalDateTime createdAt;
}
