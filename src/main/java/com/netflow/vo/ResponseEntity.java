package com.netflow.vo;


import lombok.Data;

/**
 * 响应实体
 */
@Data
public class ResponseEntity {

    private boolean success;
    private Object message;

    public ResponseEntity(Object message, boolean success) {
        this.message = message;
        this.success = success;
    }

    public ResponseEntity(boolean success) {
        this.success = success;
    }

    public static ResponseEntity success(Object message) {
        return new ResponseEntity(message,true);
    }
    public static ResponseEntity success() {
        return new ResponseEntity(true);
    }

    public static ResponseEntity fail(Object message) {
        return new ResponseEntity(message,false);
    }
    public static ResponseEntity fail() {
        return new ResponseEntity(false);
    }
}
