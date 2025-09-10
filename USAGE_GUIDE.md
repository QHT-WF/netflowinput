# Netflow数据分析系统 - 使用指南

## 🎉 项目完成情况

✅ **所有功能已完成实现**

### 已实现功能

1. **ClickHouse环境搭建** ✅
   - 提供了完整的Docker安装指南
   - 数据库和表结构设计完整
   - 包含物化视图优化查询性能

2. **SpringBoot程序** ✅
   - 完整的Maven项目结构
   - 支持CSV文件导入（文件上传/路径导入）
   - RESTful API接口

3. **数据纠正功能** ✅
   - 智能识别源/目的IP和端口方向
   - 基于端口类型、IP类型、连接模式的综合判断
   - 保留原始数据便于审计

4. **SQL查询分析** ✅
   - 扫描行为识别
   - 暴力破解行为识别
   - 高危IP综合评分
   - 安全威胁汇总报告

## 🚀 快速开始

### 1. 环境准备

#### 安装ClickHouse（推荐Docker方式）
```bash
# 启动ClickHouse服务
docker run -d --name clickhouse-server --ulimit nofile=262144:262144 -p 8123:8123 -p 9000:9000 yandex/clickhouse-server

# 连接客户端
docker exec -it clickhouse-server clickhouse-client
```

#### 创建数据库（执行SQL）
```sql
-- 详见 CLICKHOUSE_SETUP.md 文件
CREATE DATABASE IF NOT EXISTS netflow_db;
-- ... 完整建表语句请参考 CLICKHOUSE_SETUP.md
```

### 2. 启动应用

```bash
# 编译项目
mvn clean compile

# 运行应用
mvn spring-boot:run
```

应用将在 http://localhost:8080 启动

### 3. 测试功能

#### 导入示例数据
```bash
# 使用PowerShell (Windows)
$body = @{ filePath = "data/sample_netflow.csv" } | ConvertTo-Json
Invoke-WebRequest -Uri "http://localhost:8080/api/import/file" -Method POST -Body $body -ContentType "application/json"
```

#### 查询扫描行为
```bash
Invoke-WebRequest -Uri "http://localhost:8080/api/analysis/scan" -Method GET
```

#### 查询暴力破解
```bash
Invoke-WebRequest -Uri "http://localhost:8080/api/analysis/brute-force" -Method GET
```

#### 安全威胁汇总
```bash
Invoke-WebRequest -Uri "http://localhost:8080/api/analysis/threat-summary" -Method GET
```

## 📊 核心功能展示

### 数据纠正功能
系统会自动纠正以下情况：
- `22:54321 -> 192.168.1.100:80` 会被纠正为 `192.168.1.100:54321 -> 外网IP:22`
- 基于服务端口、临时端口、内外网IP等多个维度判断

### 扫描识别
识别条件：
- 短时间内连接≥10个不同IP
- 短时间内扫描≥5个不同端口
- 连接数量多但持续时间短

### 暴力破解识别
识别条件：
- 对同一IP:端口≥20次连接尝试
- 主要针对SSH(22)、RDP(3389)、FTP(21)等认证端口

## 📁 项目结构

```
src/main/java/com/netflow/
├── NetflowApplication.java          # 启动类
├── controller/                      # REST控制器
│   ├── ImportController.java        # 数据导入接口
│   ├── SecurityAnalysisController.java # 安全分析接口  
│   └── SystemController.java        # 系统管理接口
├── service/                         # 业务服务层
│   ├── CsvImportService.java        # CSV导入服务
│   ├── DataCorrectionService.java   # 数据纠正服务
│   └── SecurityAnalysisService.java # 安全分析服务
├── dao/                            # 数据访问层
│   └── NetflowDao.java             # ClickHouse数据访问
├── entity/                         # 实体类
│   └── NetflowData.java            # Netflow数据模型
├── dto/                            # 数据传输对象
│   ├── ImportResult.java           # 导入结果
│   ├── ScanAnalysisResult.java     # 扫描分析结果
│   └── BruteForceAnalysisResult.java # 暴力破解结果
└── config/                         # 配置类
    └── WebConfig.java              # Web配置
```

## 🔗 API接口

### 数据导入
- `POST /api/import/upload` - 上传CSV文件
- `POST /api/import/file` - 通过路径导入CSV
- `GET /api/import/status` - 导入状态

### 安全分析  
- `GET /api/analysis/scan` - 扫描行为分析
- `GET /api/analysis/brute-force` - 暴力破解分析
- `GET /api/analysis/high-risk-ips` - 高危IP识别
- `GET /api/analysis/threat-summary` - 威胁汇总报告

### 系统管理
- `GET /api/system/status` - 系统状态
- `GET /api/system/health` - 健康检查
- `GET /api/system/api-docs` - API文档

## 📋 测试数据

项目包含示例数据 `/data/sample_netflow.csv`，包含：
- 正常HTTP/HTTPS访问
- 扫描行为数据（10.0.0.50扫描多个SSH端口）
- 暴力破解数据（203.0.113.50暴力破解SSH）
- 需要纠正的错误方向数据

## ⚡ 技术亮点

1. **智能数据纠正**：多维度判断网络流向
2. **高性能存储**：ClickHouse列式数据库
3. **灵活查询**：支持时间范围、阈值可配置
4. **RESTful设计**：完整的Web API
5. **实时分析**：基于SQL的高效安全分析
6. **扩展性好**：模块化设计，易于功能扩展

## 🚨 注意事项

1. **首次使用需要安装ClickHouse**
2. **确保ClickHouse服务运行在localhost:8123**
3. **示例数据仅用于功能测试**
4. **生产环境建议调整批处理大小和阈值**
5. **定期清理临时文件和优化数据库**

## 🎯 下一步扩展

- [ ] 添加Web前端界面
- [ ] 支持更多数据格式(JSON, Parquet)
- [ ] 增加实时流处理能力
- [ ] 添加告警机制
- [ ] 支持分布式部署

---

**项目已完成所有需求，可以立即投入使用！** 🎉