package com.netflow.util;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import lombok.extern.slf4j.Slf4j;

import javax.annotation.Resource;

/**
 * 数据库初始化工具类
 */
@Slf4j
@Component
public class DatabaseInitializer {
    
    @Resource
    private JdbcTemplate jdbcTemplate;
    
    /**
     * 重建netflow_data表
     */
    public void rebuildNetflowTable() {
        try {
            log.info("开始重建netflow_data表...");
            
            // 删除旧表
            log.info("删除旧表...");
            jdbcTemplate.execute("DROP TABLE IF EXISTS netflow_data");
            
            // 创建新表
            log.info("创建新表...");
            String createTableSql = "CREATE TABLE netflow_data (" +
                    "id UUID DEFAULT generateUUIDv4(), " +
                    "IN_BYTES UInt64 DEFAULT 0 COMMENT '入方向字节数', " +
                    "IN_PKTS UInt32 DEFAULT 0 COMMENT '入方向包数', " +
                    "OUT_BYTES UInt64 DEFAULT 0 COMMENT '出方向字节数', " +
                    "OUT_PKTS UInt32 DEFAULT 0 COMMENT '出方向包数', " +
                    "IP_SRC_ADDR String COMMENT '源IP地址', " +
                    "IP_DST_ADDR String COMMENT '目的IP地址', " +
                    "PROTOCOL UInt8 DEFAULT 6 COMMENT '协议类型', " +
                    "L4_SRC_PORT UInt16 COMMENT '源端口', " +
                    "L4_DST_PORT UInt16 COMMENT '目的端口', " +
                    "TOS UInt8 DEFAULT 0 COMMENT '服务类型', " +
                    "DST_TOS UInt8 DEFAULT 0 COMMENT '目标服务类型', " +
                    "TCP_FLAGS UInt8 DEFAULT 0 COMMENT 'TCP标志位', " +
                    "start_time DateTime COMMENT '开始时间', " +
                    "end_time DateTime COMMENT '结束时间', " +
                    "src_region String DEFAULT '' COMMENT '源地区', " +
                    "dst_region String DEFAULT '' COMMENT '目标地区', " +
                    "src_group UInt16 DEFAULT 0 COMMENT '源分组', " +
                    "dst_group UInt16 DEFAULT 0 COMMENT '目标分组', " +
                    "area String DEFAULT '' COMMENT '区域', " +
                    "FLOW_SAMPLER_ID String DEFAULT '' COMMENT '流采样器ID', " +
                    "user_scope UInt16 DEFAULT 0 COMMENT '用户范围', " +
                    "created_at DateTime DEFAULT now() COMMENT '创建时间', " +
                    "is_corrected UInt8 DEFAULT 0 COMMENT '是否已纠正', " +
                    "original_src_ip String DEFAULT '' COMMENT '原始源IP', " +
                    "original_dst_ip String DEFAULT '' COMMENT '原始目的IP', " +
                    "original_src_port UInt16 DEFAULT 0 COMMENT '原始源端口', " +
                    "original_dst_port UInt16 DEFAULT 0 COMMENT '原始目的端口'" +
                    ") ENGINE = MergeTree() " +
                    "PARTITION BY toYYYYMM(start_time) " +
                    "ORDER BY (start_time, IP_SRC_ADDR, IP_DST_ADDR, L4_SRC_PORT, L4_DST_PORT) " +
                    "SETTINGS index_granularity = 8192";
            
            jdbcTemplate.execute(createTableSql);
            
            // 验证表创建
            log.info("验证表结构...");
            jdbcTemplate.execute("DESCRIBE netflow_data");
            
            // 测试插入
            log.info("测试数据插入...");
            String testInsertSql = "INSERT INTO netflow_data (" +
                    "IN_BYTES, IN_PKTS, OUT_BYTES, OUT_PKTS, " +
                    "IP_SRC_ADDR, IP_DST_ADDR, PROTOCOL, " +
                    "L4_SRC_PORT, L4_DST_PORT, " +
                    "TOS, DST_TOS, TCP_FLAGS, " +
                    "start_time, end_time, " +
                    "src_region, dst_region, src_group, dst_group, " +
                    "area, FLOW_SAMPLER_ID, user_scope, " +
                    "is_corrected, original_src_ip, original_dst_ip, original_src_port, original_dst_port" +
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
            
            jdbcTemplate.update(testInsertSql, 
                    1024L, 10, 512L, 5,
                    "192.168.1.100", "8.8.8.8", 17,
                    45678, 53,
                    0, 0, 0,
                    java.sql.Timestamp.valueOf(java.time.LocalDateTime.now()),
                    java.sql.Timestamp.valueOf(java.time.LocalDateTime.now()),
                    "", "", 0, 0,
                    "", "", 0,
                    0, "", "", 0, 0
            );
            
            Long count = jdbcTemplate.queryForObject("SELECT count() FROM netflow_data", Long.class);
            log.info("表重建完成！当前记录数: {}", count);
            
        } catch (Exception e) {
            log.error("重建表失败: {}", e.getMessage(), e);
            throw new RuntimeException("重建表失败", e);
        }
    }
}