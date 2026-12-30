# 后端反向代理公共参数（被 nexusiam.conf 的 location include）
# 两张 map（$nexusiam_client_ip、$nexusiam_forwarded_proto）定义在那个 conf 的 http 上下文里：
# 本文件是被 include 进 location 的，map 写在这里 nginx 会拒绝启动。
proxy_http_version 1.1;
proxy_set_header Host              $host;
# 内层网关不是边缘节点：$remote_addr 是 Docker 网桥 IP（172.x），不能拿它覆盖外层已写好的
# 真实客户端 IP。取外层覆盖式写下的 X-Real-IP，缺席才回退本层对端；X-Real-IP 与 XFF 同一个单值，
# 与 deploy/k8s/45-gateway-config.yaml 的 $nexusiam_client_ip 语义一致。
proxy_set_header X-Real-IP         $nexusiam_client_ip;
# 覆盖而不是追加：后端 IpUtils 取 XFF 最左值且不做任何受信代理判定，追加会让客户端自带一个
# X-Forwarded-For: 1.2.3.4 就把自己在审计日志、登录历史、限流键、账号锁定计数、UEBA 基线、
# IP 信誉、策略 CIDR 条件、API Key 源 IP 白名单里全部变成 1.2.3.4。覆盖后 XFF 恒为单元素。
proxy_set_header X-Forwarded-For   $nexusiam_client_ip;
# 有则保留、无则回退 $scheme：本层只 listen 80，内外层之间是明文，$scheme 恒为 http，
# 覆盖会抹掉外层终结的 https ⇒ 后端 request.isSecure() 恒假，NXI_LINK_TOKEN 这类
# 按请求派生 Secure 的 Cookie 会在 HTTPS 部署上丢掉 Secure。
proxy_set_header X-Forwarded-Proto $nexusiam_forwarded_proto;
proxy_set_header X-Forwarded-Host  $host;
proxy_set_header X-Forwarded-Port  $server_port;
proxy_set_header Connection        "";

proxy_connect_timeout 5s;
proxy_send_timeout    60s;
proxy_read_timeout    60s;

proxy_buffering    off;
proxy_request_buffering off;

# 透传链路追踪与租户标识头
proxy_pass_request_headers on;
