package com.netflow.dto;

import lombok.Data;
import lombok.Builder;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 暴力破解分析结果DTO
 * 
 * @author Netflow Team
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class BruteForceAnalysisResult {
    
    /**
     * 攻击源IP
     */
    private String sourceIp;
    
    /**
     * 目标IP
     */
    private String destIp;
    
    /**
     * 目标端口
     */
    private Integer destPort;
    
    /**
     * 攻击日期
     */
    private LocalDateTime attackDate;
    
    /**
     * 尝试次数
     */
    private Long attemptCount;
    
    /**
     * 首次尝试时间
     */
    private LocalDateTime firstAttemptTime;
    
    /**
     * 最后尝试时间
     */
    private LocalDateTime lastAttemptTime;
}

/**
 * 暴力破解汇总结果DTO
 * 
 * @author Netflow Team
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
class BruteForceSummary {
    
    /**
     * 攻击源IP
     */
    private String sourceIp;
    
    /**
     * 攻击的目标信息列表
     */
    private List<BruteForceTarget> targets;
    
    /**
     * 总攻击次数
     */
    private Long totalAttempts;
    
    /**
     * 攻击的IP数量
     */
    private Long targetIpCount;
    
    /**
     * 攻击的端口数量
     */
    private Long targetPortCount;
}

/**
 * 暴力破解目标信息DTO
 * 
 * @author Netflow Team
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
class BruteForceTarget {
    
    /**
     * 目标IP
     */
    private String targetIp;
    
    /**
     * 目标端口
     */
    private Integer targetPort;
    
    /**
     * 对该目标的攻击次数
     */
    private Long attemptCount;
}