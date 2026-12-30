package com.nexusiam.template.mail;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.util.CodecUtils;
import com.nexusiam.common.util.JsonUtils;
import com.nexusiam.template.entity.MailConfigEntity;
import com.nexusiam.template.provider.AliyunRpcSigner;
import com.nexusiam.template.provider.TencentTc3Signer;
import jakarta.mail.internet.MimeMessage;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

/**
 * 邮件投递：SMTP（JavaMail）与服务商 HTTP API（SENDGRID / ALIYUN_DM / TENCENT_SES，RestClient 直连）。
 */
@Slf4j
@Service
public class MailDispatchService {

    private final RestClient restClient = RestClient.builder().build();

    public MailModels.SendOutcome send(MailConfigEntity config, String password, String apiKey,
                                       MailModels.MailMessage message) {
        String provider = config.getProvider() == null ? "SMTP" : config.getProvider().toUpperCase();
        try {
            return switch (provider) {
                case "SENDGRID" -> sendSendgrid(config, apiKey, message);
                case "ALIYUN_DM" -> sendAliyunDm(config, apiKey, message);
                case "TENCENT_SES" -> sendTencentSes(config, apiKey, message);
                default -> sendSmtp(config, password, message);
            };
        } catch (BizException e) {
            return MailModels.SendOutcome.builder()
                    .success(false)
                    .provider(provider)
                    .errorCode(e.getErrorCode().name())
                    .errorMessage(e.getMessage())
                    .build();
        } catch (Exception e) {
            log.warn("mail send failed via {}: {}", provider, e.getMessage());
            return MailModels.SendOutcome.builder()
                    .success(false)
                    .provider(provider)
                    .errorCode("MAIL_SEND_FAILED")
                    .errorMessage(e.getMessage())
                    .build();
        }
    }

    // ============================== SMTP ==============================

    private MailModels.SendOutcome sendSmtp(MailConfigEntity config, String password,
                                            MailModels.MailMessage message) throws Exception {
        if (config.getHost() == null || config.getHost().isBlank()) {
            throw new BizException(ErrorCode.MAIL_SEND_FAILED, "SMTP 服务器未配置");
        }
        JavaMailSenderImpl sender = new JavaMailSenderImpl();
        sender.setHost(config.getHost());
        sender.setPort(config.getPort() == null ? 465 : config.getPort());
        sender.setDefaultEncoding("UTF-8");
        if (config.getUsername() != null && !config.getUsername().isBlank()) {
            sender.setUsername(config.getUsername());
            sender.setPassword(password == null ? "" : password);
        }
        Properties props = sender.getJavaMailProperties();
        props.put("mail.transport.protocol", "smtp");
        props.put("mail.smtp.auth", "true");
        if (config.getUseSsl() != null && config.getUseSsl() == 1) {
            props.put("mail.smtp.ssl.enable", "true");
        }
        if (config.getUseStarttls() != null && config.getUseStarttls() == 1) {
            props.put("mail.smtp.starttls.enable", "true");
        }
        props.put("mail.smtp.connectiontimeout", String.valueOf(
                config.getConnectionTimeoutMs() == null ? 5000 : config.getConnectionTimeoutMs()));
        props.put("mail.smtp.timeout", String.valueOf(
                config.getReadTimeoutMs() == null ? 10000 : config.getReadTimeoutMs()));
        props.put("mail.smtp.writetimeout", String.valueOf(
                config.getReadTimeoutMs() == null ? 10000 : config.getReadTimeoutMs()));

        MimeMessage mime = sender.createMimeMessage();
        MimeMessageHelper helper = new MimeMessageHelper(mime, false, "UTF-8");
        helper.setFrom(config.getFromAddress(),
                config.getFromName() == null ? "" : config.getFromName());
        helper.setTo(message.getTo().toArray(new String[0]));
        if (config.getReplyTo() != null && !config.getReplyTo().isBlank()) {
            helper.setReplyTo(config.getReplyTo());
        }
        helper.setSubject(message.getSubject() == null ? "" : message.getSubject());
        if (message.getHtml() != null) {
            helper.setText(message.getHtml(), true);
        } else {
            helper.setText(message.getText() == null ? "" : message.getText(), false);
        }
        sender.send(mime);
        return MailModels.SendOutcome.builder()
                .success(true)
                .provider("SMTP")
                .providerMessageId(mime.getMessageID())
                .build();
    }

    // ============================== SendGrid ==============================

    private MailModels.SendOutcome sendSendgrid(MailConfigEntity config, String apiKey,
                                                MailModels.MailMessage message) {
        if (apiKey == null || apiKey.isBlank()) {
            throw new BizException(ErrorCode.MAIL_SEND_FAILED, "SendGrid API Key 未配置");
        }
        String endpoint = config.getApiEndpoint() == null || config.getApiEndpoint().isBlank()
                ? "https://api.sendgrid.com" : config.getApiEndpoint();
        Map<String, Object> personalization = new LinkedHashMap<>();
        List<Map<String, String>> to = new ArrayList<>();
        message.getTo().forEach(addr -> to.add(Map.of("email", addr)));
        personalization.put("to", to);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("personalizations", List.of(personalization));
        Map<String, String> from = new LinkedHashMap<>();
        from.put("email", config.getFromAddress());
        if (config.getFromName() != null) {
            from.put("name", config.getFromName());
        }
        body.put("from", from);
        if (config.getReplyTo() != null && !config.getReplyTo().isBlank()) {
            body.put("reply_to", Map.of("email", config.getReplyTo()));
        }
        body.put("subject", message.getSubject());
        body.put("content", List.of(Map.of(
                "type", message.getHtml() != null ? "text/html" : "text/plain",
                "value", message.getHtml() != null ? message.getHtml() : message.getText())));

        var response = restClient.post()
                .uri(endpoint + "/v3/mail/send")
                .header("Authorization", "Bearer " + apiKey)
                .contentType(MediaType.APPLICATION_JSON)
                .body(JsonUtils.toJson(body))
                .exchange((req, res) -> {
                    String respBody = new String(res.getBody().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                    if (res.getStatusCode().is2xxSuccessful()) {
                        String messageId = res.getHeaders().getFirst("X-Message-Id");
                        return MailModels.SendOutcome.builder()
                                .success(true).provider("SENDGRID").providerMessageId(messageId).build();
                    }
                    return MailModels.SendOutcome.builder()
                            .success(false).provider("SENDGRID")
                            .errorCode("HTTP_" + res.getStatusCode().value())
                            .errorMessage(truncate(respBody))
                            .build();
                });
        return response;
    }

    // ============================== 阿里云邮件推送 ==============================

    private MailModels.SendOutcome sendAliyunDm(MailConfigEntity config, String accessKeySecretPair,
                                                MailModels.MailMessage message) {
        // apiKey 存储格式：{AccessKeyId}:{AccessKeySecret}
        String[] pair = splitPair(accessKeySecretPair);
        String endpoint = config.getApiEndpoint() == null || config.getApiEndpoint().isBlank()
                ? "https://dm.aliyuncs.com" : config.getApiEndpoint();
        Map<String, String> params = AliyunRpcSigner.commonParams(
                "SingleSendMail", "2015-11-23", pair[0],
                config.getRegion() == null ? "cn-hangzhou" : config.getRegion());
        params.put("AccountName", config.getFromAddress());
        params.put("AddressType", "1");
        params.put("ReplyToAddress", config.getReplyTo() != null && !config.getReplyTo().isBlank() ? "true" : "false");
        params.put("ToAddress", String.join(",", message.getTo()));
        params.put("Subject", message.getSubject() == null ? "" : message.getSubject());
        if (message.getHtml() != null) {
            params.put("HtmlBody", message.getHtml());
        } else {
            params.put("TextBody", message.getText() == null ? "" : message.getText());
        }
        String query = AliyunRpcSigner.signAndBuildQuery(params, pair[1]);
        return getJson(endpoint + "/?" + query, "ALIYUN_DM", "RequestId");
    }

    // ============================== 腾讯云 SES ==============================

    private MailModels.SendOutcome sendTencentSes(MailConfigEntity config, String credentialPair,
                                                  MailModels.MailMessage message) {
        // apiKey 存储格式：{SecretId}:{SecretKey}
        String[] pair = splitPair(credentialPair);
        String host = "ses.tencentcloudapi.com";
        String endpoint = config.getApiEndpoint() == null || config.getApiEndpoint().isBlank()
                ? "https://" + host : config.getApiEndpoint();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("FromEmailAddress", config.getFromName() == null
                ? config.getFromAddress()
                : config.getFromName() + " <" + config.getFromAddress() + ">");
        body.put("DestinationToAddress", message.getTo());
        body.put("Subject", message.getSubject() == null ? "" : message.getSubject());
        if (message.getHtml() != null) {
            body.put("Html", message.getHtml());
        } else {
            body.put("Simple", message.getText() == null ? "" : message.getText());
        }
        String payload = JsonUtils.toJson(body);
        Map<String, String> headers = TencentTc3Signer.sign(pair[0], pair[1], "ses", host,
                "SendEmail", "2020-10-02", config.getRegion(), payload);
        return postJson(endpoint, headers, payload, "TENCENT_SES", "MessageId");
    }

    // ============================== HTTP 辅助 ==============================

    private MailModels.SendOutcome getJson(String url, String provider, String idField) {
        return restClient.get()
                .uri(url)
                .exchange((req, res) -> {
                    String respBody = new String(res.getBody().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                    return parseOutcome(provider, res.getStatusCode().is2xxSuccessful(),
                            res.getStatusCode().value(), respBody, idField);
                });
    }

    private MailModels.SendOutcome postJson(String url, Map<String, String> headers, String payload,
                                            String provider, String idField) {
        var spec = restClient.post()
                .uri(url)
                .contentType(MediaType.APPLICATION_JSON)
                .body(payload);
        headers.forEach(spec::header);
        return spec.exchange((req, res) -> {
            String respBody = new String(res.getBody().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            return parseOutcome(provider, res.getStatusCode().is2xxSuccessful(),
                    res.getStatusCode().value(), respBody, idField);
        });
    }

    private MailModels.SendOutcome parseOutcome(String provider, boolean http2xx, int status,
                                                String respBody, String idField) {
        Map<String, Object> json = JsonUtils.toMap(respBody);
        Map<String, Object> response = json;
        if (json.get("Response") instanceof Map<?, ?> inner) {
            response = JsonUtils.toMap(JsonUtils.toJson(inner));
        }
        Object error = response.get("Error");
        boolean success = http2xx && error == null
                && (!response.containsKey("Code") || "OK".equalsIgnoreCase(String.valueOf(response.get("Code"))));
        if (success) {
            Object id = response.get(idField);
            return MailModels.SendOutcome.builder()
                    .success(true)
                    .provider(provider)
                    .providerMessageId(id == null ? CodecUtils.uuid() : String.valueOf(id))
                    .build();
        }
        String errorMessage = error instanceof Map<?, ?> err ? String.valueOf(err) : truncate(respBody);
        String errorCode = error instanceof Map<?, ?> err && err.get("Code") != null
                ? String.valueOf(err.get("Code"))
                : (response.get("Code") == null ? "HTTP_" + status : String.valueOf(response.get("Code")));
        return MailModels.SendOutcome.builder()
                .success(false)
                .provider(provider)
                .errorCode(errorCode)
                .errorMessage(errorMessage)
                .build();
    }

    private static String[] splitPair(String value) {
        if (value == null || !value.contains(":")) {
            throw new BizException(ErrorCode.MAIL_SEND_FAILED, "服务商凭证格式应为 AccessKeyId:AccessKeySecret");
        }
        int idx = value.indexOf(':');
        return new String[]{value.substring(0, idx), value.substring(idx + 1)};
    }

    private static String truncate(String value) {
        if (value == null) {
            return null;
        }
        return value.length() > 1000 ? value.substring(0, 1000) : value;
    }
}
