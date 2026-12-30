-- =====================================================================
-- NexusIAM v1.0 - 参考数据种子（幂等）
-- 需要密码哈希 / 密钥加密的动态数据由 Java DataBootstrap 初始化
--
-- 播种规则：不存在才插入，不回写已有行。
-- 本文件每次启动均执行（spring.sql.init.mode=always），而以下记录在控制台均可编辑：
-- 平台设置 → 国际化、认证安全 → 会话策略 / MFA 策略、身份管理 → 口令策略、
-- 治理与合规 → 审批流定义。
-- 使用 ON DUPLICATE KEY UPDATE 回写内容列会在每次重启时将运维修改过的值重置为出厂值，
-- 且修改当时生效、无错误提示，故统一写为 ON DUPLICATE KEY UPDATE id = id：
-- 命中唯一键时不报错也不改数据，其余错误（列缺失、数据超长、外键）照常抛出，
-- 配合 continue-on-error=false 使启动失败。
-- 已知限制：内置行按 name / code 判重，这些表无独立稳定编码列，改名后重启会补插一条出厂行，
-- 需手工删除多余记录。
-- =====================================================================

-- 多语言文案（tenant_id = 0 为平台内置，可被租户覆盖）
INSERT INTO nxi_i18n_message (tenant_id, locale, namespace, msg_key, msg_value, system_builtin) VALUES
(0,'zh-CN','login','login.title','登录',1),
(0,'zh-CN','login','login.subtitle','统一身份认证',1),
(0,'zh-CN','login','login.username','用户名 / 邮箱 / 手机号',1),
(0,'zh-CN','login','login.password','口令',1),
(0,'zh-CN','login','login.submit','登录',1),
(0,'zh-CN','login','login.forgot','忘记密码？',1),
(0,'zh-CN','login','login.register','注册账号',1),
(0,'zh-CN','login','login.method.password','账号口令',1),
(0,'zh-CN','login','login.method.sms','短信验证码',1),
(0,'zh-CN','login','login.method.email','邮箱验证码',1),
(0,'zh-CN','login','login.method.passkey','Passkey',1),
(0,'zh-CN','login','login.method.social','社交登录',1),
(0,'zh-CN','login','login.method.sso','企业 SSO',1),
(0,'zh-CN','login','login.method.magic','邮箱链接',1),
(0,'zh-CN','login','login.mfa.title','两步验证',1),
(0,'zh-CN','login','login.mfa.subtitle','请输入验证码以完成登录',1),
(0,'zh-CN','login','login.mfa.totp','动态口令 (TOTP)',1),
(0,'zh-CN','login','login.mfa.email','邮箱验证码',1),
(0,'zh-CN','login','login.mfa.sms','短信验证码',1),
(0,'zh-CN','login','login.mfa.webauthn','Passkey / 安全密钥',1),
(0,'zh-CN','login','login.mfa.push','推送确认',1),
(0,'zh-CN','login','login.mfa.recovery','恢复码',1),
(0,'zh-CN','login','login.otp.send','发送验证码',1),
(0,'zh-CN','login','login.otp.resend','重新发送',1),
(0,'zh-CN','login','login.error.badCredential','登录失败，请检查账号与口令',1),
(0,'zh-CN','login','login.error.locked','账号已锁定，请稍后再试',1),
(0,'zh-CN','login','login.error.suspended','账号已被停用，请联系管理员',1),
(0,'zh-CN','login','login.error.pending','账号尚未激活，请先完成邮箱验证',1),
(0,'zh-CN','login','login.error.expired','登录状态已过期，请重新登录',1),
(0,'zh-CN','login','login.device.trust','记住此设备，30 天内免二次验证',1),
(0,'zh-CN','register','register.title','注册账号',1),
(0,'zh-CN','register','register.submit','注册',1),
(0,'zh-CN','register','register.hasAccount','已有账号？去登录',1),
(0,'zh-CN','register','register.agreement','我已阅读并同意相关协议',1),
(0,'zh-CN','register','register.success','注册成功，请查收验证邮件',1),
(0,'zh-CN','console','console.title','NexusIAM 管理控制台',1),
(0,'zh-CN','console','console.logout','退出登录',1),
(0,'zh-CN','console','console.profile','个人中心',1),
(0,'zh-CN','common','common.confirm','确定',1),
(0,'zh-CN','common','common.cancel','取消',1),
(0,'zh-CN','common','common.save','保存',1),
(0,'zh-CN','common','common.delete','删除',1),
(0,'zh-CN','common','common.edit','编辑',1),
(0,'zh-CN','common','common.search','搜索',1),
(0,'zh-CN','common','common.reset','重置',1),
(0,'zh-CN','common','common.create','新建',1),
(0,'zh-CN','common','common.status','状态',1),
(0,'zh-CN','common','common.actions','操作',1),
(0,'zh-CN','common','common.enabled','启用',1),
(0,'zh-CN','common','common.disabled','停用',1),
(0,'en-US','login','login.title','Sign in',1),
(0,'en-US','login','login.subtitle','Unified Identity Authentication',1),
(0,'en-US','login','login.username','Username / Email / Mobile',1),
(0,'en-US','login','login.password','Password',1),
(0,'en-US','login','login.submit','Sign In',1),
(0,'en-US','login','login.forgot','Forgot password?',1),
(0,'en-US','login','login.register','Create account',1),
(0,'en-US','login','login.method.password','Password',1),
(0,'en-US','login','login.method.sms','SMS Code',1),
(0,'en-US','login','login.method.email','Email Code',1),
(0,'en-US','login','login.method.passkey','Passkey',1),
(0,'en-US','login','login.method.social','Social',1),
(0,'en-US','login','login.method.sso','Enterprise SSO',1),
(0,'en-US','login','login.method.magic','Magic Link',1),
(0,'en-US','login','login.mfa.title','Two-Factor Authentication',1),
(0,'en-US','login','login.mfa.subtitle','Enter the verification code to continue',1),
(0,'en-US','login','login.mfa.totp','Authenticator App',1),
(0,'en-US','login','login.mfa.email','Email Code',1),
(0,'en-US','login','login.mfa.sms','SMS Code',1),
(0,'en-US','login','login.mfa.webauthn','Security Key / Passkey',1),
(0,'en-US','login','login.mfa.push','Push Notification',1),
(0,'en-US','login','login.mfa.recovery','Use a recovery code',1),
(0,'en-US','login','login.otp.send','Send Code',1),
(0,'en-US','login','login.otp.resend','Resend',1),
(0,'en-US','login','login.error.badCredential','Invalid username or password',1),
(0,'en-US','login','login.error.locked','Account is locked, please try again later',1),
(0,'en-US','login','login.error.suspended','Account is suspended, contact your administrator',1),
(0,'en-US','login','login.error.pending','Account is not activated yet',1),
(0,'en-US','login','login.error.expired','Session expired, please sign in again',1),
(0,'en-US','login','login.device.trust','Trust this device for 30 days',1),
(0,'en-US','register','register.title','Create Account',1),
(0,'en-US','register','register.submit','Sign Up',1),
(0,'en-US','register','register.hasAccount','Already have an account? Sign in',1),
(0,'en-US','register','register.agreement','I have read and agree to',1),
(0,'en-US','register','register.success','Registered. Please check your inbox to verify.',1),
(0,'en-US','console','console.title','NexusIAM Admin Console',1),
(0,'en-US','console','console.logout','Sign out',1),
(0,'en-US','console','console.profile','Profile',1),
(0,'en-US','common','common.confirm','Confirm',1),
(0,'en-US','common','common.cancel','Cancel',1),
(0,'en-US','common','common.save','Save',1),
(0,'en-US','common','common.delete','Delete',1),
(0,'en-US','common','common.edit','Edit',1),
(0,'en-US','common','common.search','Search',1),
(0,'en-US','common','common.reset','Reset',1),
(0,'en-US','common','common.create','Create',1),
(0,'en-US','common','common.status','Status',1),
(0,'en-US','common','common.actions','Actions',1),
(0,'en-US','common','common.enabled','Enabled',1),
(0,'en-US','common','common.disabled','Disabled',1)
-- 幂等：只补插，不回写（理由见文件头）
ON DUPLICATE KEY UPDATE id = id;

-- 门户其余页面（找回密码 / 授权确认 / 自助注册 / 语言切换）的文案。
-- 与上面同一套幂等规则：控制台「平台设置 → 国际化」里改过的值不会被重启覆盖。
INSERT INTO nxi_i18n_message (tenant_id, locale, namespace, msg_key, msg_value, system_builtin) VALUES
(0,'zh-CN','login','login.forgot.title','找回密码',1),
(0,'zh-CN','login','login.forgot.subtitle','填写账号，我们会把重置链接发送到已绑定的邮箱或手机',1),
(0,'zh-CN','login','login.forgot.channel.email','邮箱',1),
(0,'zh-CN','login','login.forgot.channel.sms','短信',1),
(0,'zh-CN','login','login.forgot.submit','发送重置链接',1),
(0,'zh-CN','login','login.forgot.sent','如果该账号存在，重置链接已发出，请留意查收',1),
(0,'zh-CN','login','login.forgot.back','返回登录',1),
(0,'zh-CN','login','login.consent.title','授权确认',1),
(0,'zh-CN','login','login.consent.subtitle','该应用申请访问以下权限',1),
(0,'zh-CN','login','login.consent.approve','同意授权',1),
(0,'zh-CN','login','login.consent.deny','拒绝',1),
(0,'zh-CN','login','login.language','语言',1),
(0,'zh-CN','login','login.theme.dark','深色',1),
(0,'zh-CN','login','login.theme.light','浅色',1),
(0,'zh-CN','register','register.subtitle','创建账号以继续使用',1),
(0,'zh-CN','register','register.username','用户名',1),
(0,'zh-CN','register','register.displayName','姓名',1),
(0,'zh-CN','register','register.email','邮箱',1),
(0,'zh-CN','register','register.mobile','手机号',1),
(0,'zh-CN','register','register.password','口令',1),
(0,'zh-CN','register','register.confirmPassword','确认口令',1),
(0,'zh-CN','register','register.verificationCode','验证码',1),
(0,'zh-CN','register','register.invitationCode','邀请码',1),
(0,'zh-CN','register','register.sendCode','获取验证码',1),
(0,'zh-CN','register','register.resend','重新发送',1),
(0,'zh-CN','register','register.codeSent','验证码已发送',1),
(0,'zh-CN','register','register.disabled','当前未开放自助注册，请联系管理员开通账号',1),
(0,'zh-CN','register','register.required','该项为必填',1),
(0,'zh-CN','register','register.passwordMismatch','两次输入的口令不一致',1),
(0,'zh-CN','register','register.agreementRequired','请先阅读并同意服务条款',1),
(0,'en-US','login','login.forgot.title','Reset Password',1),
(0,'en-US','login','login.forgot.subtitle','Enter your account and we will send a reset link to your bound email or mobile',1),
(0,'en-US','login','login.forgot.channel.email','Email',1),
(0,'en-US','login','login.forgot.channel.sms','SMS',1),
(0,'en-US','login','login.forgot.submit','Send Reset Link',1),
(0,'en-US','login','login.forgot.sent','If that account exists, a reset link is on its way',1),
(0,'en-US','login','login.forgot.back','Back to Sign in',1),
(0,'en-US','login','login.consent.title','Authorize',1),
(0,'en-US','login','login.consent.subtitle','This application requests access to',1),
(0,'en-US','login','login.consent.approve','Approve',1),
(0,'en-US','login','login.consent.deny','Deny',1),
(0,'en-US','login','login.language','Language',1),
(0,'en-US','login','login.theme.dark','Dark',1),
(0,'en-US','login','login.theme.light','Light',1),
(0,'en-US','register','register.subtitle','Create an account to continue',1),
(0,'en-US','register','register.username','Username',1),
(0,'en-US','register','register.displayName','Full Name',1),
(0,'en-US','register','register.email','Email',1),
(0,'en-US','register','register.mobile','Mobile',1),
(0,'en-US','register','register.password','Password',1),
(0,'en-US','register','register.confirmPassword','Confirm Password',1),
(0,'en-US','register','register.verificationCode','Verification Code',1),
(0,'en-US','register','register.invitationCode','Invitation Code',1),
(0,'en-US','register','register.sendCode','Send Code',1),
(0,'en-US','register','register.resend','Resend',1),
(0,'en-US','register','register.codeSent','Verification code sent',1),
(0,'en-US','register','register.disabled','Self-registration is not open. Please contact your administrator.',1),
(0,'en-US','register','register.required','This field is required',1),
(0,'en-US','register','register.passwordMismatch','The two passwords do not match',1),
(0,'en-US','register','register.agreementRequired','Please read and accept the terms first',1)
-- 幂等：只补插，不回写（理由见文件头）
ON DUPLICATE KEY UPDATE id = id;

-- 门户实际在用、上面两批却没覆盖到的词条：图形验证码、魔法链接、Passkey、二段认证各因子、
-- 找回密码的令牌分支、注册校验与结果提示。
--
-- 中文值一律与前端一致： t(key, fallback) 的兜底文案，逐字一致。兜底是词条缺失时的真实渲染结果，
-- 种子若另写一套说法，装好的库与没装好的库就会各说各话，排查时根本分不清哪边是「对的」。
-- 缺这批词的直接后果：英文租户看到中英混排 —— 未播种的 key 只会回落到内置中文。
INSERT INTO nxi_i18n_message (tenant_id, locale, namespace, msg_key, msg_value, system_builtin) VALUES
(0,'zh-CN','common','common.retry','重试',1),
(0,'zh-CN','login','login.agreement','我已阅读并同意相关协议',1),
(0,'zh-CN','login','login.orContinueWith','或使用以下方式登录',1),
(0,'zh-CN','login','login.upstream.unavailable','暂不可用',1),
(0,'zh-CN','login','login.captcha.placeholder','图中算式的结果',1),
(0,'zh-CN','login','login.captcha.image','人机校验图片',1),
(0,'zh-CN','login','login.captcha.refresh','换一张',1),
(0,'zh-CN','login','login.captcha.unavailable','验证码加载失败',1),
(0,'zh-CN','login','login.captcha.retryHint','人机校验暂时不可用，点击重试；仍失败请联系管理员',1),
(0,'zh-CN','login','login.error.incomplete','登录未完成，请重试',1),
(0,'zh-CN','login','login.error.verify','验证失败，请重试',1),
(0,'zh-CN','login','login.password.changed','口令已修改，请使用新口令重新登录',1),
(0,'zh-CN','login','login.password.reset','口令已重置，请使用新口令登录',1),
(0,'zh-CN','login','login.passkey.hint','使用本机已注册的 Passkey 或安全密钥免密登录，无需输入账号与口令',1),
(0,'zh-CN','login','login.passkey.submit','使用 Passkey 登录',1),
(0,'zh-CN','login','login.passkey.unsupported','当前浏览器不支持 Passkey，请改用账号密码登录',1),
(0,'zh-CN','login','login.magic.username','用户名 / 邮箱',1),
(0,'zh-CN','login','login.magic.submit','发送登录链接',1),
(0,'zh-CN','login','login.magic.sent','登录链接已发送',1),
(0,'zh-CN','login','login.magic.error','发送失败，请稍后重试',1),
(0,'zh-CN','login','login.magic.unavailable','该账号无法使用邮箱链接登录',1),
(0,'zh-CN','login','login.magic.tokenPlaceholder','或粘贴链接中的 token',1),
(0,'zh-CN','login','login.magic.tokenSubmit','使用令牌登录',1),
(0,'zh-CN','login','login.magic.tokenInvalid','链接已失效，请重新申请',1),
(0,'zh-CN','login','login.otp.code','验证码',1),
(0,'zh-CN','login','login.otp.sentTo','验证码已发送至',1),
(0,'zh-CN','login','login.otp.hint.sms','输入账号，验证码会发送到该账号已绑定的手机',1),
(0,'zh-CN','login','login.otp.hint.email','输入账号，验证码会发送到该账号已绑定的邮箱',1),
(0,'zh-CN','login','login.otp.sent.sms','如果该账号已绑定手机，验证码已通过短信发出',1),
(0,'zh-CN','login','login.otp.sent.email','如果该账号已绑定邮箱，验证码已发出',1),
(0,'zh-CN','login','login.otp.error','发送失败，请稍后重试',1),
(0,'zh-CN','login','login.otp.codeInvalid','验证码不正确或已过期',1),
(0,'zh-CN','login','login.otp.ttl','验证码有效期',1),
(0,'zh-CN','login','login.mfa.submit','验证并登录',1),
(0,'zh-CN','login','login.mfa.back','返回重新登录',1),
(0,'zh-CN','login','login.mfa.expiresIn','请在有效期内完成',1),
(0,'zh-CN','login','login.mfa.issuing','正在下发验证凭证…',1),
(0,'zh-CN','login','login.mfa.totp.hint','输入身份验证器 App 上的 6 位动态口令',1),
(0,'zh-CN','login','login.mfa.webauthn.hint','使用已注册的 Passkey 或安全密钥完成验证',1),
(0,'zh-CN','login','login.mfa.webauthn.submit','使用 Passkey 验证',1),
(0,'zh-CN','login','login.mfa.webauthn.verifying','正在校验断言…',1),
(0,'zh-CN','login','login.mfa.webauthn.unsupported','当前浏览器不支持 Passkey，请改用其他因子',1),
(0,'zh-CN','login','login.mfa.push.pending','已推送到你的设备，请在手机上确认',1),
(0,'zh-CN','login','login.mfa.push.numberMatching','请在手机上选择与上方一致的数字',1),
(0,'zh-CN','login','login.mfa.push.resend','重新推送',1),
(0,'zh-CN','login','login.mfa.push.updated','推送状态已更新',1),
(0,'zh-CN','login','login.mfa.push.denied','已在手机上拒绝本次登录',1),
(0,'zh-CN','login','login.mfa.push.expired','推送已过期，请重新下发',1),
(0,'zh-CN','login','login.mfa.recovery.code','恢复码',1),
(0,'zh-CN','login','login.mfa.recovery.hint','输入注册时保存的恢复码，每个恢复码只能使用一次',1),
(0,'zh-CN','login','login.forgot.token','重置令牌',1),
(0,'zh-CN','login','login.forgot.goReset','我已收到令牌，去设置新口令',1),
(0,'zh-CN','login','login.forgot.resetSubtitle','输入收到的重置令牌并设置新口令',1),
(0,'zh-CN','login','login.forgot.newPassword','新口令',1),
(0,'zh-CN','login','login.forgot.confirmPassword','确认新口令',1),
(0,'zh-CN','login','login.forgot.reset','重置口令',1),
(0,'zh-CN','login','login.forgot.sent.sms','如果该账号已绑定手机，重置验证码已通过短信发出',1),
(0,'zh-CN','login','login.forgot.error.noChannel','该账号未绑定可用的联系方式，请联系管理员重置口令',1),
(0,'zh-CN','login','login.forgot.error.request','申请失败，请稍后重试',1),
(0,'zh-CN','login','login.forgot.error.reset','口令重置失败，令牌可能已过期',1),
(0,'zh-CN','register','register.usernameHint','2-64 位字母、数字与 . _ @ -',1),
(0,'zh-CN','register','register.usernameInvalid','用户名只能包含字母、数字和 . _ @ -，长度 2-64',1),
(0,'zh-CN','register','register.emailInvalid','邮箱格式不正确',1),
(0,'zh-CN','register','register.mobileInvalid','手机号格式不正确',1),
(0,'zh-CN','register','register.codeFailed','验证码发送失败，请稍后重试',1),
(0,'zh-CN','register','register.failed','注册失败，请稍后重试',1),
(0,'zh-CN','register','register.loginLink','已有账号？去登录',1),
(0,'zh-CN','register','register.success.pending','注册成功，账号需管理员激活后即可登录',1),
(0,'zh-CN','register','register.success.active','注册成功，请使用新账号登录',1),
(0,'zh-CN','register','register.verify.noTarget','当前注册页没有可用于核验的联系方式字段',1),
(0,'en-US','common','common.retry','Retry',1),
(0,'en-US','login','login.agreement','I have read and agree to the terms',1),
(0,'en-US','login','login.orContinueWith','Or continue with',1),
(0,'en-US','login','login.upstream.unavailable','Unavailable',1),
(0,'en-US','login','login.captcha.placeholder','Result of the calculation',1),
(0,'en-US','login','login.captcha.image','CAPTCHA image',1),
(0,'en-US','login','login.captcha.refresh','New image',1),
(0,'en-US','login','login.captcha.unavailable','Failed to load the CAPTCHA',1),
(0,'en-US','login','login.captcha.retryHint','CAPTCHA is temporarily unavailable. Click retry; if it keeps failing, contact your administrator.',1),
(0,'en-US','login','login.error.incomplete','Sign-in did not complete. Please try again.',1),
(0,'en-US','login','login.error.verify','Verification failed. Please try again.',1),
(0,'en-US','login','login.password.changed','Your password has been changed. Please sign in with the new one.',1),
(0,'en-US','login','login.password.reset','Your password has been reset. Please sign in with the new one.',1),
(0,'en-US','login','login.passkey.hint','Sign in with a passkey or security key registered on this device. No username or password needed.',1),
(0,'en-US','login','login.passkey.submit','Sign in with passkey',1),
(0,'en-US','login','login.passkey.unsupported','This browser does not support passkeys. Please sign in with your username and password.',1),
(0,'en-US','login','login.magic.username','Username / Email',1),
(0,'en-US','login','login.magic.submit','Email me a sign-in link',1),
(0,'en-US','login','login.magic.sent','Sign-in link sent',1),
(0,'en-US','login','login.magic.error','Sending failed. Please try again later.',1),
(0,'en-US','login','login.magic.unavailable','Magic-link sign-in is not available for this account',1),
(0,'en-US','login','login.magic.tokenPlaceholder','Or paste the token from the link',1),
(0,'en-US','login','login.magic.tokenSubmit','Sign in with token',1),
(0,'en-US','login','login.magic.tokenInvalid','This link is no longer valid. Please request a new one.',1),
(0,'en-US','login','login.otp.code','Verification code',1),
(0,'en-US','login','login.otp.sentTo','Code sent to',1),
(0,'en-US','login','login.otp.hint.sms','Enter your account. The code is sent to the mobile number on file.',1),
(0,'en-US','login','login.otp.hint.email','Enter your account. The code is sent to the email address on file.',1),
(0,'en-US','login','login.otp.sent.sms','If a mobile number is on file, the code has been sent by SMS',1),
(0,'en-US','login','login.otp.sent.email','If an email address is on file, the code is on its way',1),
(0,'en-US','login','login.otp.error','Sending failed. Please try again later.',1),
(0,'en-US','login','login.otp.codeInvalid','Incorrect or expired code',1),
(0,'en-US','login','login.otp.ttl','Code valid for',1),
(0,'en-US','login','login.mfa.submit','Verify and sign in',1),
(0,'en-US','login','login.mfa.back','Back to sign in',1),
(0,'en-US','login','login.mfa.expiresIn','Complete this step before it expires',1),
(0,'en-US','login','login.mfa.issuing','Issuing verification challenge...',1),
(0,'en-US','login','login.mfa.totp.hint','Enter the 6-digit code from your authenticator app',1),
(0,'en-US','login','login.mfa.webauthn.hint','Verify with a registered passkey or security key',1),
(0,'en-US','login','login.mfa.webauthn.submit','Verify with passkey',1),
(0,'en-US','login','login.mfa.webauthn.verifying','Verifying assertion...',1),
(0,'en-US','login','login.mfa.webauthn.unsupported','This browser does not support passkeys. Please use another factor.',1),
(0,'en-US','login','login.mfa.push.pending','Sent to your device. Please approve it on your phone.',1),
(0,'en-US','login','login.mfa.push.numberMatching','Tap the matching number on your phone',1),
(0,'en-US','login','login.mfa.push.resend','Resend push',1),
(0,'en-US','login','login.mfa.push.updated','Push status updated',1),
(0,'en-US','login','login.mfa.push.denied','This sign-in was denied on your phone',1),
(0,'en-US','login','login.mfa.push.expired','The push notification expired. Please resend it.',1),
(0,'en-US','login','login.mfa.recovery.code','Recovery code',1),
(0,'en-US','login','login.mfa.recovery.hint','Enter a recovery code you saved at enrolment. Each code works only once.',1),
(0,'en-US','login','login.forgot.token','Reset token',1),
(0,'en-US','login','login.forgot.goReset','I have a reset token. Set a new password',1),
(0,'en-US','login','login.forgot.resetSubtitle','Enter the reset token you received and choose a new password',1),
(0,'en-US','login','login.forgot.newPassword','New password',1),
(0,'en-US','login','login.forgot.confirmPassword','Confirm new password',1),
(0,'en-US','login','login.forgot.reset','Reset password',1),
(0,'en-US','login','login.forgot.sent.sms','If a mobile number is on file, a reset code has been sent by SMS',1),
(0,'en-US','login','login.forgot.error.noChannel','This account has no verified contact on file. Please ask your administrator to reset the password.',1),
(0,'en-US','login','login.forgot.error.request','Request failed. Please try again later.',1),
(0,'en-US','login','login.forgot.error.reset','Password reset failed. The token may have expired.',1),
(0,'en-US','register','register.usernameHint','2-64 letters, digits and . _ @ -',1),
(0,'en-US','register','register.usernameInvalid','Username may only contain letters, digits and . _ @ -, 2-64 characters',1),
(0,'en-US','register','register.emailInvalid','Invalid email format',1),
(0,'en-US','register','register.mobileInvalid','Invalid mobile number',1),
(0,'en-US','register','register.codeFailed','Failed to send the code. Please try again later.',1),
(0,'en-US','register','register.failed','Registration failed. Please try again later.',1),
(0,'en-US','register','register.loginLink','Already have an account? Sign in',1),
(0,'en-US','register','register.success.pending','Registration complete. Your account will be usable once an administrator activates it.',1),
(0,'en-US','register','register.success.active','Registration complete. Please sign in with your new account.',1),
(0,'en-US','register','register.verify.noTarget','This registration form has no contact field available for verification',1)
-- 幂等：只补插，不回写（理由见文件头）
ON DUPLICATE KEY UPDATE id = id;

-- 平台级告警规则
--
-- 一个检测类型只可能有一条规则生效（AnomalyDetectionService.rulesByType 按 detection_type 收敛，
-- 后出现的同型规则被静默丢弃），所以下面绝不能出现两行相同的 detection_type。
INSERT INTO nxi_alert_rule (tenant_id, code, name, description, category, detection_type, window_minutes, severity, channels, auto_action, cooldown_minutes, ai_explain_enabled, status) VALUES
(0,'RULE_BRUTE_FORCE','暴力破解检测','同一账号或 IP 在窗口期内连续登录失败超过阈值','THRESHOLD','BRUTE_FORCE',10,'HIGH','INBOX,EMAIL','REQUIRE_MFA',30,1,'ACTIVE'),
(0,'RULE_IMPOSSIBLE_TRAVEL','不可能旅行','同一账号在极短时间内从地理距离过大的两地登录','UEBA','IMPOSSIBLE_TRAVEL',60,'CRITICAL','INBOX,EMAIL','TERMINATE_SESSION',60,1,'ACTIVE'),
(0,'RULE_NEW_GEO','新地理位置登录','账号首次出现的国家/地区登录','UEBA','NEW_GEO',60,'MEDIUM','INBOX','REQUIRE_MFA',1440,1,'ACTIVE'),
(0,'RULE_NEW_DEVICE','新设备登录','账号首次出现的设备指纹登录','UEBA','NEW_DEVICE',60,'LOW','INBOX','NONE',1440,1,'ACTIVE'),
(0,'RULE_ANOMALY_HOUR','异常时段登录','偏离用户历史登录时段基线','UEBA','ANOMALY_HOUR',60,'MEDIUM','INBOX','REQUIRE_MFA',720,1,'ACTIVE'),
(0,'RULE_FREQ_DEVIATION','登录频率异常','登录频率显著偏离基线（3σ）','UEBA','FREQ_DEVIATION',1440,'MEDIUM','INBOX','NONE',1440,1,'ACTIVE'),
(0,'RULE_PRIVILEGE_ESCALATION','权限提升','高权限角色被授予或权限范围显著扩大','PATTERN','PRIVILEGE_ESCALATION',1440,'HIGH','INBOX,EMAIL','NONE',60,1,'ACTIVE'),
(0,'RULE_DORMANT_ACCOUNT','休眠账号激活','长期未登录账号突然活跃','PATTERN','DORMANT_ACCOUNT',1440,'MEDIUM','INBOX','NONE',10080,1,'ACTIVE'),
(0,'RULE_BULK_EXPORT','异常批量导出','窗口内导出操作条数或单次导出行数超过阈值','PATTERN','BULK_EXPORT',1440,'HIGH','INBOX,EMAIL','NONE',1440,1,'ACTIVE'),
(0,'RULE_SESSION_HIJACK','会话劫持迹象','活跃会话的 IP 与设备指纹同时突变','UEBA','SESSION_HIJACK',5,'CRITICAL','INBOX,EMAIL','TERMINATE_SESSION',15,1,'ACTIVE'),
(0,'RULE_AGENT_ANOMALY','Agent 行为异常','AI Agent 工具调用频率或范围显著偏离基线','UEBA','AGENT_ANOMALY',60,'HIGH','INBOX,EMAIL','NONE',60,1,'ACTIVE')
-- 幂等：只补插，不回写（理由见文件头）
ON DUPLICATE KEY UPDATE id = id;

-- 平台级默认密码策略
INSERT INTO nxi_password_policy (tenant_id, name, min_length, max_length, require_uppercase, require_lowercase, require_digit, require_special, disallow_username, history_count, expire_days, warn_before_days, max_failed_attempts, lock_duration_minutes, is_default, status) VALUES
(0,'默认策略',8,64,1,1,1,1,1,5,0,7,5,30,1,'ACTIVE'),
(0,'强安全策略',12,128,1,1,1,1,1,12,90,14,3,60,0,'ACTIVE'),
(0,'等保三级策略',8,32,1,1,1,1,1,5,90,7,5,15,0,'ACTIVE')
ON DUPLICATE KEY UPDATE id = id;

-- 平台级默认会话策略
-- 默认位显式写在 is_default 列上，无后置补标步骤：租户默认策略的选取结果须在种子中可见，
-- 不依赖 UPDATE 的隐式挑选规则。
-- 「高安全会话策略」保持 ACTIVE 但不占默认位：该记录可被应用绑定或由管理员切换为默认，
-- 停用将移除一个可用选项。
INSERT INTO nxi_session_policy (tenant_id, name, scope_type, absolute_timeout_minutes, idle_timeout_minutes, max_concurrent_sessions, concurrent_strategy, remember_me_days, hijack_detection, slo_enabled, slo_mode, is_default, status) VALUES
(0,'默认会话策略','TENANT',480,30,5,'KICK_OLDEST',7,1,1,'BACK_CHANNEL',1,'ACTIVE'),
(0,'高安全会话策略','TENANT',120,15,2,'REJECT_NEW',0,1,1,'BACK_CHANNEL',0,'ACTIVE')
ON DUPLICATE KEY UPDATE id = id;

-- 平台级默认 MFA 策略
-- 默认位同样显式写在 is_default 列上，与会话策略一致：哪条是租户默认必须落在种子里看得见的位置，
-- 而不是藏在一段挑选规则（每租户 id 最小的启用行）背后。「自适应 MFA」占默认位，
-- 另外两条保持 ACTIVE 但不占默认位是有意的——它们是「可被应用绑定、但不作为租户默认」的候选，
-- 与上面 nxi_password_policy 的三条同构。
INSERT INTO nxi_mfa_policy (tenant_id, name, description, mode, enabled_factors, preferred_factor, risk_threshold, remember_device_days, allow_recovery_code, enforce_enrollment, is_default, status) VALUES
(0,'自适应 MFA','根据风险评分动态决定是否要求二次认证','ADAPTIVE','TOTP,EMAIL_OTP,WEBAUTHN,SMS_OTP,PUSH','TOTP',60,30,1,0,1,'ACTIVE'),
(0,'强制 MFA','所有登录均要求二次认证','ALWAYS','TOTP,WEBAUTHN,EMAIL_OTP,SMS_OTP','WEBAUTHN',0,0,1,1,0,'ACTIVE'),
(0,'关闭 MFA','仅密码登录（不推荐用于生产）','NEVER','TOTP','TOTP',100,30,1,0,0,'ACTIVE')
ON DUPLICATE KEY UPDATE id = id;

-- 平台级默认审批流
-- match_conditions 的键必须与 ApprovalMatchConditions 的字段逐字对齐：JsonUtils 关掉了
-- FAIL_ON_UNKNOWN_PROPERTIES，而 ApprovalFlowService.contains 把「字段为空」当成「不限制」，
-- 所以键名拼错不是少一条限制，而是把这条流程变成匹配一切——配上 ORDER BY priority ASC，
-- 零审批节点的「低风险自动审批」会第一个命中，CRITICAL 申请被自动批准、零人工审批人。
-- 键名与 approverType 词表均由 SeedApprovalFlowDriftTest 校验，且一律从 DTO 的注解上读。
-- 这里刻意只有三条、没有 FLOW_ACCESS_REVIEW：ApprovalTaskService.start 唯一的调用方是 TempPermissionService，
-- 访问复核有自己的 AccessReviewService 生命周期，从不经过审批引擎，播一条审批流给它就是一条永不动的死配置。
INSERT INTO nxi_approval_flow (tenant_id, code, name, business_type, match_conditions, steps, timeout_minutes, timeout_action, notify_channels, priority, status) VALUES
(0,'FLOW_LOW_RISK','低风险自动审批','TEMP_PERMISSION','{"riskLevels":["LOW"]}','[]',0,'REJECT','INBOX',10,'ACTIVE'),
(0,'FLOW_ONE_LEVEL','单级主管审批','TEMP_PERMISSION','{"riskLevels":["MEDIUM"]}','[{"step":1,"name":"直属主管","approverType":"ORG_LEADER","approveMode":"ANY","timeoutMinutes":1440,"timeoutAction":"REJECT"}]',1440,'REJECT','INBOX,EMAIL',50,'ACTIVE'),
(0,'FLOW_TWO_LEVEL','两级审批（高风险）','TEMP_PERMISSION','{"riskLevels":["HIGH","CRITICAL"]}','[{"step":1,"name":"直属主管","approverType":"ORG_LEADER","approveMode":"ANY","timeoutMinutes":720,"timeoutAction":"ESCALATE"},{"step":2,"name":"安全管理员","approverType":"ROLE","roleCode":"SECURITY_ADMIN","approveMode":"ANY","timeoutMinutes":720,"timeoutAction":"REJECT"}]',1440,'REJECT','INBOX,EMAIL',90,'ACTIVE')
ON DUPLICATE KEY UPDATE id = id;

