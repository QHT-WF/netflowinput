package com.netflow.dto;

import lombok.Data;
import lombok.Builder;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;

/**
 * CSV导入结果DTO
 * 
 * @author Netflow Team
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ImportResult {
    
    /**
     * 是否成功
     */
    private boolean success;
    
    /**
     * 处理的总记录数
     */
    private long totalRecords;
    
    /**
     * 成功导入的记录数
     */
    private long successRecords;
    
    /**
     * 失败的记录数
     */
    private long failedRecords;
    
    /**
     * 纠正的记录数
     */
    private long correctedRecords;
    
    /**
     * 错误消息
     */
    private String errorMessage;
    
    /**
     * 处理耗时（毫秒）
     */
    private long processingTimeMs;
}