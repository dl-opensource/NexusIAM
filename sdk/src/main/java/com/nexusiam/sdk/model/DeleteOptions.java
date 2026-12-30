package com.nexusiam.sdk.model;

/**
 * 删除类接口的可选参数。
 *
 * <p>不传该对象同样合法，等价于 {@code force=false}：服务端拒绝删除仍在使用的资源
 * （有效用户、被主体引用的角色），需先停用或解绑。</p>
 */
public class DeleteOptions {

    private Boolean force = false;
    private String reason;

    public DeleteOptions() {
    }

    public DeleteOptions(Boolean force, String reason) {
        this.force = force;
        this.reason = reason;
    }

    public static DeleteOptions force() {
        return new DeleteOptions(true, null);
    }

    public Boolean getForce() {
        return force;
    }

    public DeleteOptions setForce(Boolean force) {
        this.force = force;
        return this;
    }

    public String getReason() {
        return reason;
    }

    public DeleteOptions setReason(String reason) {
        this.reason = reason;
        return this;
    }
}
