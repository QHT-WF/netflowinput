package com.netflow.dto;

import lombok.Data;
import lombok.Builder;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 扫描行为分析结果DTO
 * 
 * @author Netflow Team
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ScanAnalysisResult {
    
    /**
     * 扫描源IP
     */
    private String sourceIp;
    
    /**
     * 扫描日期
     */
    private LocalDateTime scanDate;
    
    /**
     * 唯一目标IP数量
     */
    private Long uniqueDestIps;
    
    /**
     * 唯一目标端口数量
     */
    private Long uniqueDestPorts;
    
    /**
     * 总连接数
     */
    private Long totalConnections;
    
    /**
     * 首次扫描时间
     */
    private LocalDateTime firstScanTime;
    
    /**
     * 最后扫描时间
     */
    private LocalDateTime lastScanTime;
    
    /**
     * 扫描的目标IP列表
     */
    private List<String> targetIps;
    
    /**
     * 扫描的目标端口列表
     */
    private List<Integer> targetPorts;
}