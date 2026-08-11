package com.onegbits.hostdoctor.exception;

public final class TargetBlockedException extends HostDoctorException {

    private TargetBlockedException(String message) {
        super(message);
    }

    public static TargetBlockedException forHost(String host, String reason) {
        return new TargetBlockedException(String.format(
            "Target '%s' is blocked in safe mode (%s). Disable safe mode explicitly to allow it.",
            host,
            reason
        ));
    }

    public static TargetBlockedException forIp(String host, String ip, String reason) {
        return new TargetBlockedException(String.format(
            "Target '%s' resolves to %s (%s), which is blocked in safe mode. Disable safe mode explicitly to allow it.",
            host,
            ip,
            reason
        ));
    }
}
