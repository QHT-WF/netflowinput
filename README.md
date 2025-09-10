# Netflow数据分析系统

基于SpringBoot + ClickHouse的网络流量数据分析系统，用于识别扫描和暴力破解行为。

## 项目特性

- ✅ CSV格式Netflow数据导入
- ✅ 智能数据纠正（源/目的IP和端口方向纠正）
- ✅ 扫描行为识别
- ✅ 暴力破解行为识别
- ✅ 高危IP地址识别
- ✅ RESTful API接口
- ✅ 实时安全威胁分析

## 技术栈

- **后端框架**: Spring Boot 2.7.0
- **数据库**: ClickHouse
- **构建工具**: Maven
- **数据处理**: Apache Commons CSV
- **开发语言**: Java 8+

## 环境要求

- Java 8+
- Maven 3.6+
- ClickHouse 数据库

## 快速开始

### 1. 环境准备

#### 安装ClickHouse（推荐使用Docker）
```bash
# 拉取并启动ClickHouse服务器
docker run -d --name clickhouse-server --ulimit nofile=262144:262144 -p 8123:8123 -p 9000:9000 yandex/clickhouse-server

# 连接到ClickHouse客户端
docker exec -it clickhouse-server clickhouse-client
```

#### 创建数据库和表
```sql
-- 参见 CLICKHOUSE_SETUP.md 文件中的详细说明
CREATE DATABASE IF NOT EXISTS netflow_db;
-- ... 其他建表语句
```

### 2. 项目构建

```bash
# 克隆项目
git clone <repository-url>
cd netflow-input

# 构建项目
mvn clean compile

# 运行项目
mvn spring-boot:run
```

### 3. 配置说明

编辑 `src/main/resources/application.properties`：

```properties
# ClickHouse数据库配置
spring.datasource.url=jdbc:clickhouse://localhost:8123/netflow_db
spring.datasource.username=default
spring.datasource.password=

# 应用配置
server.port=8080
app.csv.batch-size=1000
```

## API接口

### 数据导入接口

#### 上传CSV文件
```http
POST /api/import/upload
Content-Type: multipart/form-data

文件参数: file (CSV格式)
```

#### 通过文件路径导入
```http
POST /api/import/file
Content-Type: application/json

{
  "filePath": "/path/to/your/netflow.csv"
}
```

### 安全分析接口

#### 查询扫描行为
```http
GET /api/analysis/scan?startTime=2024-01-01T00:00:00&endTime=2024-01-01T23:59:59
```

#### 查询暴力破解行为
```http
GET /api/analysis/brute-force?startTime=2024-01-01T00:00:00&endTime=2024-01-01T23:59:59
```

#### 获取高危IP列表
```http
GET /api/analysis/high-risk-ips?startTime=2024-01-01T00:00:00&endTime=2024-01-01T23:59:59
```

#### 安全威胁汇总报告
```http
GET /api/analysis/threat-summary?startTime=2024-01-01T00:00:00&endTime=2024-01-01T23:59:59
```

### 系统管理接口

#### 系统状态
```http
GET /api/system/status
```

#### 健康检查
```http
GET /api/system/health
```

## 数据格式

### CSV文件格式要求

CSV文件必须包含以下五元组字段（字段名不区分大小写）：

- `source_ip` (源IP地址)
- `dest_ip` (目的IP地址) 
- `source_port` (源端口)
- `dest_port` (目的端口)
- `start_time` (开始时间)

可选字段：
- `protocol` (协议类型，默认TCP)
- `bytes_sent` (传输字节数)
- `packets_sent` (传输包数)
- `duration` (连接持续时间)

### 示例数据

参见 `data/sample_netflow.csv` 文件。

## 数据纠正机制

系统会自动识别和纠正数据中的源/目的方向问题：

1. **端口判断**：服务端口(80, 443, 22, 3389等)应在目的端
2. **临时端口判断**：临时端口(32768-65535)通常是客户端
3. **IP类型判断**：内网IP更可能是客户端
4. **连接模式识别**：识别出站/入站连接模式

## 安全分析算法

### 扫描行为识别
- 短时间内连接大量不同IP地址(≥10个)
- 短时间内扫描大量不同端口(≥5个)
- 连接数量异常但持续时间很短

### 暴力破解识别
- 对特定IP特定端口大量连接尝试(≥20次)
- 主要针对认证端口(SSH, RDP, FTP等)
- 短时间内连接频率异常高

### 高危IP评分
- 综合扫描和暴力破解行为评分
- 基于攻击目标数量、尝试次数等因素
- 分为极高、高、中、低、较低五个风险等级

## 测试数据

项目提供了示例数据 `data/sample_netflow.csv`，包含：
- 正常网络访问
- 扫描行为数据
- 暴力破解攻击数据
- 需要纠正方向的数据

## 开发说明

### 项目结构
```
src/main/java/com/netflow/
├── NetflowApplication.java          # Spring Boot启动类
├── controller/                      # REST API控制器
├── service/                         # 业务逻辑服务
├── dao/                            # 数据访问层
├── entity/                         # 实体类
├── dto/                            # 数据传输对象
└── config/                         # 配置类
```

### 核心服务类
- `CsvImportService`: CSV数据导入服务
- `DataCorrectionService`: 数据纠正服务
- `SecurityAnalysisService`: 安全分析服务
- `NetflowDao`: 数据访问对象

## 部署说明

### 生产环境部署

1. 修改生产环境配置
2. 构建JAR包：`mvn clean package`
3. 运行：`java -jar target/netflow-input-1.0.0.jar`

### Docker部署

可参考 `CLICKHOUSE_SETUP.md` 中的Docker配置。

## 注意事项

1. 确保ClickHouse服务正常运行
2. 根据数据量调整批处理大小
3. 定期清理临时文件
4. 监控系统资源使用情况
5. 根据实际情况调整安全分析阈值

## 许可证

本项目采用 MIT 许可证。