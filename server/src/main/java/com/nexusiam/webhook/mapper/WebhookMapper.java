package com.nexusiam.webhook.mapper;

import com.baomidou.mybatisplus.core.mapper.BaseMapper;
import com.nexusiam.webhook.entity.WebhookEntity;
import org.apache.ibatis.annotations.Mapper;

@Mapper
public interface WebhookMapper extends BaseMapper<WebhookEntity> {
}
