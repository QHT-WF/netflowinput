package com.netflow.entity;

import lombok.Data;
import lombok.Builder;
import lombok.NoArgsConstructor;
import lombok.AllArgsConstructor;

import java.time.LocalDateTime;

/**
 * Netflow数据实体类
 * 直接对应数据库表字段，字段名与CSV完全一致
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class NetflowData {
    
    // 主键
    private String id;
    
    // 原始Netflow字段 - 与CSV字段名完全对应
    private Long IN_BYTES;
    private Integer IN_PKTS;
    private Long OUT_BYTES;
    private Integer OUT_PKTS;
    private String IP_SRC_ADDR;
    private String IP_DST_ADDR;
    private Integer PROTOCOL;
    private Integer L4_SRC_PORT;
    private Integer L4_DST_PORT;
    private Integer TOS;
    private Integer DST_TOS;
    private Integer TCP_FLAGS;
    private LocalDateTime start_time;
    private LocalDateTime end_time;
    private String src_region;
    private String dst_region;
    private Integer src_group;
    private Integer dst_group;
    private String area;
    private String FLOW_SAMPLER_ID;
    private Integer user_scope;
    
    // 系统字段
    private LocalDateTime created_at;
    
    // 数据纠正字段
    // 0 未纠正, 1 已纠正
    private Integer is_corrected;
    // 原始源IP
    private String original_src_ip;
    // 原始目的IP
    private String original_dst_ip;
    // 原始源端口
    private Integer original_src_port;
    // 原始目的端口
    private Integer original_dst_port;
}