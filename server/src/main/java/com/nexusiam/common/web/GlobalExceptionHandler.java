package com.nexusiam.common.web;

import com.nexusiam.common.api.BizException;
import com.nexusiam.common.api.ErrorCode;
import com.nexusiam.common.api.R;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.validation.BindException;
import org.springframework.validation.FieldError;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.servlet.NoHandlerFoundException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import java.util.stream.Collectors;

@Slf4j
@RestControllerAdvice
public class GlobalExceptionHandler {

    @ExceptionHandler(BizException.class)
    public R<Void> handleBiz(BizException e, HttpServletRequest request) {
        ErrorCode code = e.getErrorCode();
        if (code.getCode() >= 9000) {
            log.error("business error at {}: {}", request.getRequestURI(), e.getMessage(), e);
        } else {
            log.warn("business error at {}: [{}] {}", request.getRequestURI(), code.getCode(), e.getMessage());
        }
        return R.fail(code.getCode(), e.getMessage());
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    @ResponseStatus(HttpStatus.OK)
    public R<Void> handleValidation(MethodArgumentNotValidException e) {
        String message = e.getBindingResult().getFieldErrors().stream()
                .map(f -> f.getField() + ": " + defaultMessage(f))
                .collect(Collectors.joining("; "));
        return R.fail(ErrorCode.VALIDATION_FAILED, message);
    }

    @ExceptionHandler(BindException.class)
    public R<Void> handleBind(BindException e) {
        String message = e.getFieldErrors().stream()
                .map(f -> f.getField() + ": " + defaultMessage(f))
                .collect(Collectors.joining("; "));
        return R.fail(ErrorCode.VALIDATION_FAILED, message);
    }

    @ExceptionHandler(ConstraintViolationException.class)
    public R<Void> handleConstraint(ConstraintViolationException e) {
        String message = e.getConstraintViolations().stream()
                .map(v -> v.getPropertyPath() + ": " + v.getMessage())
                .collect(Collectors.joining("; "));
        return R.fail(ErrorCode.VALIDATION_FAILED, message);
    }

    private String defaultMessage(FieldError error) {
        return error.getDefaultMessage() == null ? ErrorCode.VALIDATION_FAILED.getMessage() : error.getDefaultMessage();
    }

    @ExceptionHandler({MissingServletRequestParameterException.class,
            MethodArgumentTypeMismatchException.class,
            HttpMessageNotReadableException.class})
    public R<Void> handleBadRequest(Exception e) {
        log.warn("bad request: {}", e.getMessage());
        return R.fail(ErrorCode.BAD_REQUEST, e.getMessage());
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public R<Void> handleUploadTooLarge(MaxUploadSizeExceededException e) {
        return R.fail(ErrorCode.PAYLOAD_TOO_LARGE);
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public R<Void> handleMethodNotSupported(HttpRequestMethodNotSupportedException e) {
        return R.fail(ErrorCode.BAD_REQUEST, e.getMessage());
    }

    @ExceptionHandler(NoHandlerFoundException.class)
    public R<Void> handleNotFound(NoHandlerFoundException e) {
        return R.fail(ErrorCode.NOT_FOUND, e.getRequestURL());
    }

    /**
     * Spring Boot 3.2 起路径匹配不上 handler 时抛的是 NoResourceFoundException（走的是静态资源
     * 解析链），不是 NoHandlerFoundException。不单独接住它就会落进 handleOther：一个打错的 URL
     * 被记成 ERROR 级系统内部错误还带整段堆栈，既是分类失真，也给了外部刷日志的口子。
     */
    @ExceptionHandler(NoResourceFoundException.class)
    public R<Void> handleNoResource(NoResourceFoundException e) {
        log.debug("no handler for {}", e.getResourcePath());
        return R.fail(ErrorCode.NOT_FOUND, e.getResourcePath());
    }

    @ExceptionHandler(AccessDeniedException.class)
    public R<Void> handleAccessDenied(AccessDeniedException e, HttpServletRequest request) {
        log.warn("access denied at {}: {}", request.getRequestURI(), e.getMessage());
        return R.fail(ErrorCode.FORBIDDEN);
    }

    @ExceptionHandler(AuthenticationException.class)
    public R<Void> handleAuthentication(AuthenticationException e) {
        log.warn("authentication failed: {}", e.getMessage());
        return R.fail(ErrorCode.UNAUTHENTICATED, e.getMessage());
    }

    @ExceptionHandler(DuplicateKeyException.class)
    public R<Void> handleDuplicate(DuplicateKeyException e) {
        log.warn("duplicate key: {}", e.getMessage());
        return R.fail(ErrorCode.CONFLICT, "记录已存在");
    }

    @ExceptionHandler(Exception.class)
    public R<Void> handleOther(Exception e, HttpServletRequest request) {
        log.error("unhandled exception at {}", request.getRequestURI(), e);
        return R.fail(ErrorCode.INTERNAL_ERROR, "系统内部错误：" + e.getClass().getSimpleName());
    }
}
