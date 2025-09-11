-- 建表sql
CREATE TABLE netflow_data
(
    id UUID DEFAULT generateUUIDv4(),
    IN_BYTES UInt64 DEFAULT 0 COMMENT '入方向字节数',
    IN_PKTS UInt32 DEFAULT 0 COMMENT '入方向包数',
    OUT_BYTES UInt64 DEFAULT 0 COMMENT '出方向字节数',
    OUT_PKTS UInt32 DEFAULT 0 COMMENT '出方向包数',
    IP_SRC_ADDR String COMMENT '源IP地址',
    IP_DST_ADDR String COMMENT '目的IP地址',
    PROTOCOL UInt8 DEFAULT 6 COMMENT '协议类型',
    L4_SRC_PORT UInt16 COMMENT '源端口',
    L4_DST_PORT UInt16 COMMENT '目的端口',
    TOS UInt8 DEFAULT 0 COMMENT '服务类型',
    DST_TOS UInt8 DEFAULT 0 COMMENT '目标服务类型',
    TCP_FLAGS UInt8 DEFAULT 0 COMMENT 'TCP标志位',
    start_time DateTime COMMENT '开始时间',
    end_time   DateTime COMMENT '结束时间',
    src_region String DEFAULT '' COMMENT '源地区',
    dst_region String DEFAULT '' COMMENT '目标地区',
    src_group UInt16 DEFAULT 0 COMMENT '源分组',
    dst_group UInt16 DEFAULT 0 COMMENT '目标分组',
    area String DEFAULT '' COMMENT '区域',
    FLOW_SAMPLER_ID String DEFAULT '' COMMENT '流采样器ID',
    user_scope UInt16 DEFAULT 0 COMMENT '用户范围',
    created_at DateTime DEFAULT now() COMMENT '创建时间',
    is_corrected UInt8 DEFAULT 0 COMMENT '是否已纠正',
    original_src_ip String DEFAULT '' COMMENT '原始源IP',
    original_dst_ip String DEFAULT '' COMMENT '原始目的IP',
    original_src_port UInt16 DEFAULT 0 COMMENT '原始源端口',
    original_dst_port UInt16 DEFAULT 0 COMMENT '原始目的端口'
) ENGINE = MergeTree() PARTITION BY toYYYYMM(start_time)
      ORDER BY (start_time, IP_SRC_ADDR, IP_DST_ADDR, L4_SRC_PORT, L4_DST_PORT)
      SETTINGS index_granularity = 8192;
-- 扫描ip sql
SELECT IP_SRC_ADDR
FROM netflow_db.netflow_data
GROUP BY IP_SRC_ADDR
HAVING uniq(IP_DST_ADDR) >= 10
    OR uniq(L4_DST_PORT) >= 5
ORDER BY uniq(IP_DST_ADDR) DESC, uniq(L4_DST_PORT) DESC;
-- 暴力破解ip sql
SELECT IP_SRC_ADDR
FROM netflow_db.netflow_data
WHERE L4_DST_PORT IN (22, 3389, 21, 23, 80, 443, 993, 995, 110, 143, 1433, 3306, 5432)
GROUP BY IP_SRC_ADDR, IP_DST_ADDR, L4_DST_PORT
HAVING count() >= 20
ORDER BY count() DESC;
-- 暴力破解ip详情 sql
SELECT IP_SRC_ADDR     as source_ip,
       IP_DST_ADDR     as target_ip,
       L4_DST_PORT     as target_port,
       count()         as attempt_count,
       min(start_time) as first_attempt,
       max(start_time) as last_attempt
FROM netflow_db.netflow_data
where IP_SRC_ADDR IN (SELECT IP_SRC_ADDR
                      FROM netflow_db.netflow_data
                      WHERE L4_DST_PORT IN (22, 3389, 21, 23, 80, 443, 993, 995, 110, 143, 1433, 3306, 5432)
                      GROUP BY IP_SRC_ADDR, IP_DST_ADDR, L4_DST_PORT
                      HAVING count() >= 20)
GROUP BY IP_SRC_ADDR, IP_DST_ADDR, L4_DST_PORT
HAVING attempt_count >= 20
ORDER BY IP_SRC_ADDR, attempt_count
    DESC;