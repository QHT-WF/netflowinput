package com.netflow.entity;

import lombok.Data;
import lombok.Builder;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;

import java.time.LocalDateTime;

/**
 * Netflow数据实体类
 * 包含五元组数据：源IP、目的IP、源端口、目的端口、开始时间
 * 
 * @author Netflow Team
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class NetflowData {
    
    /**
     * 主键ID
     */
    private String id;
    
    /**
     * 源IP地址
     */
    private String sourceIp;
    
    /**
     * 目的IP地址
     */
    private String destIp;
    
    /**
     * 源端口
     */
    private Integer sourcePort;
    
    /**
     * 目的端口
     */
    private Integer destPort;
    
    /**
     * 开始时间
     */
    private LocalDateTime startTime;
    
    /**
     * 协议类型（TCP/UDP等）
     */
    private String protocol;
    
    /**
     * 传输字节数
     */
    private Long bytesSent;
    
    /**
     * 传输包数
     */
    private Integer packetsSent;
    
    /**
     * 连接持续时间（秒）
     */
    private Integer duration;
    
    /**
     * 是否进行了源目的纠正（0-未纠正，1-已纠正）
     */
    private Integer isCorrected;
    
    /**
     * 原始源IP（纠正前）
     */
    private String originalSourceIp;
    
    /**
     * 原始目的IP（纠正前）
     */
    private String originalDestIp;
    
    /**
     * 原始源端口（纠正前）
     */
    private Integer originalSourcePort;
    
    /**
     * 原始目的端口（纠正前）
     */
    private Integer originalDestPort;
    
    /**
     * 创建时间
     */
    private LocalDateTime createdAt;
}