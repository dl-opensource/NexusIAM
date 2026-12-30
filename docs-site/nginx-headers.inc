# 安全响应头。与 console/nginx-headers.inc 同一份：
# nginx 的 add_header 只在「本层没有任何 add_header」时才继承，
# 各 location 各自要设 Cache-Control 时会把 server 层的声明整组顶掉，
# 所以每处都 include 这一份，改一处即全生效。
add_header X-Content-Type-Options nosniff always;
add_header X-Frame-Options SAMEORIGIN always;
add_header Referrer-Policy strict-origin-when-cross-origin always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
