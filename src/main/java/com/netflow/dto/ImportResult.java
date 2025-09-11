package com.netflow.dto;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;

/**
 * CSV导入结果DTO
 */
@Data
@Builder
public class ImportResult {
    
    /**
     * 文件名
     */
    private String fileName;
    
    /**
     * 开始时间
     */
    private LocalDateTime startTime;
    
    /**
     * 结束时间
     */
    private LocalDateTime endTime;
    
    /**
     * 总记录数
     */
    private Long totalRecords;
    
    /**
     * 成功记录数
     */
    private Long successRecords;
    
    /**
     * 错误记录数
     */
    private Long errorRecords;
    
    /**
     * 是否成功
     */
    private Boolean success;
    
    /**
     * 消息
     */
    private String message;
}