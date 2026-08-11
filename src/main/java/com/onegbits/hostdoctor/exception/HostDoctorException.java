package com.onegbits.hostdoctor.exception;

public class HostDoctorException extends RuntimeException {

    public HostDoctorException(String message) {
        super(message);
    }

    public HostDoctorException(String message, Throwable cause) {
        super(message, cause);
    }
}
