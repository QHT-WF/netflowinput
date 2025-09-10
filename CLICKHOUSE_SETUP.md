# ClickHouse 环境搭建指南

## 1. 安装 ClickHouse

### Windows 环境安装（推荐使用 Docker）

```bash
# 拉取 ClickHouse 镜像
docker pull yandex/clickhouse-server

# 启动 ClickHouse 服务器
docker run -d --name clickhouse-server --ulimit nofile=262144:262144 -p 8123:8123 -p 9000:9000 yandex/clickhouse-server

# 启动 ClickHouse 客户端
docker run -it --rm --link clickhouse-server:clickhouse-server yandex/clickhouse-client --host clickhouse-server
```

### 或者下载Windows版本
从 https://clickhouse.com/docs/en/getting-started/install/ 下载Windows版本

## 2. 创建数据库和表

连接到ClickHouse后，执行以下SQL语句：

```sql
-- 创建数据库
CREATE DATABASE IF NOT EXISTS netflow_db;

-- 使用数据库
USE netflow_db;

-- 创建 netflow 数据表
CREATE TABLE IF NOT EXISTS netflow_data (
    id UUID DEFAULT generateUUIDv4(),
    source_ip String,
    dest_ip String, 
    source_port UInt16,
    dest_port UInt16,
    start_time DateTime,
    protocol String DEFAULT 'TCP',
    bytes_sent UInt64 DEFAULT 0,
    packets_sent UInt32 DEFAULT 0,
    duration UInt32 DEFAULT 0,
    -- 标记是否进行了源目的纠正
    is_corrected UInt8 DEFAULT 0,
    -- 原始数据（纠正前）
    original_source_ip String DEFAULT '',
    original_dest_ip String DEFAULT '',
    original_source_port UInt16 DEFAULT 0,
    original_dest_port UInt16 DEFAULT 0,
    -- 创建时间
    created_at DateTime DEFAULT now(),
    INDEX idx_source_ip source_ip TYPE minmax GRANULARITY 1,
    INDEX idx_dest_ip dest_ip TYPE minmax GRANULARITY 1,
    INDEX idx_start_time start_time TYPE minmax GRANULARITY 1
) ENGINE = MergeTree()
PARTITION BY toYYYYMM(start_time)
ORDER BY (start_time, source_ip, dest_ip)
SETTINGS index_granularity = 8192;

-- 创建扫描行为分析的物化视图
CREATE MATERIALIZED VIEW IF NOT EXISTS scan_analysis_mv
ENGINE = AggregatingMergeTree()
PARTITION BY toYYYYMM(start_time)
ORDER BY (source_ip, toDate(start_time))
AS SELECT
    source_ip,
    toDate(start_time) as scan_date,
    uniqState(dest_ip) as unique_dest_ips,
    uniqState(dest_port) as unique_dest_ports,
    countState() as total_connections,
    minState(start_time) as first_scan_time,
    maxState(start_time) as last_scan_time
FROM netflow_data
GROUP BY source_ip, toDate(start_time);

-- 创建暴力破解分析的物化视图  
CREATE MATERIALIZED VIEW IF NOT EXISTS brute_force_analysis_mv
ENGINE = AggregatingMergeTree()
PARTITION BY toYYYYMM(start_time)
ORDER BY (source_ip, dest_ip, dest_port)
AS SELECT
    source_ip,
    dest_ip,
    dest_port,
    toDate(start_time) as attack_date,
    countState() as attempt_count,
    minState(start_time) as first_attempt_time,
    maxState(start_time) as last_attempt_time
FROM netflow_data
WHERE dest_port IN (22, 3389, 21, 23, 80, 443, 993, 995, 110, 143)
GROUP BY source_ip, dest_ip, dest_port, toDate(start_time);
```

## 3. 验证安装

```sql
-- 查看数据库
SHOW DATABASES;

-- 查看表结构
DESCRIBE netflow_data;

-- 测试插入数据
INSERT INTO netflow_data (source_ip, dest_ip, source_port, dest_port, start_time) 
VALUES ('192.168.1.100', '192.168.1.200', 12345, 80, now());

-- 查询测试数据
SELECT * FROM netflow_data LIMIT 5;
```

## 4. 连接配置

确保在 application.properties 中正确配置：
- URL: jdbc:clickhouse://localhost:8123/netflow_db
- 用户名: default
- 密码: （通常为空）

## 5. 性能优化建议

1. 根据数据量调整 `index_granularity`
2. 合理设置分区策略（按月分区）
3. 使用物化视图加速查询
4. 定期优化表: `OPTIMIZE TABLE netflow_data`