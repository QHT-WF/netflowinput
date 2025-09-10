package com.netflow.service;

import com.netflow.entity.NetflowData;
import com.netflow.dto.ImportResult;
import com.netflow.dao.NetflowDao;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.FileReader;
import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * CSV数据导入服务
 * 
 * @author Netflow Team
 */
@Slf4j
@Service
public class CsvImportService {
    
    @Autowired
    private NetflowDao netflowDao;
    
    @Autowired
    private DataCorrectionService dataCorrectionService;
    
    @Value("${app.csv.batch-size:1000}")
    private int batchSize;
    
    // 常用的时间格式
    private static final DateTimeFormatter[] DATE_FORMATTERS = {
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"),
            DateTimeFormatter.ofPattern("yyyy/MM/dd HH:mm:ss"),
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss"),
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS"),
            DateTimeFormatter.ofPattern("MM/dd/yyyy HH:mm:ss"),
            DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm:ss")
    };
    
    // IP地址正则表达式
    private static final Pattern IP_PATTERN = Pattern.compile(
            "^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    );
    
    /**
     * 导入CSV文件
     */
    public ImportResult importCsvFile(String filePath) {
        long startTime = System.currentTimeMillis();
        
        ImportResult.ImportResultBuilder resultBuilder = ImportResult.builder()
                .success(false)
                .totalRecords(0)
                .successRecords(0)
                .failedRecords(0)
                .correctedRecords(0);
        
        try {
            log.info("开始导入CSV文件: {}", filePath);
            
            List<NetflowData> dataList = new ArrayList<>();
            long totalRecords = 0;
            long successRecords = 0;
            long failedRecords = 0;
            long correctedRecords = 0;
            
            try (FileReader reader = new FileReader(filePath);
                 CSVParser csvParser = CSVFormat.DEFAULT
                         .withFirstRecordAsHeader()
                         .withIgnoreHeaderCase()
                         .withTrim()
                         .parse(reader)) {
                
                for (CSVRecord csvRecord : csvParser) {
                    totalRecords++;
                    
                    try {
                        NetflowData data = parseCSVRecord(csvRecord);
                        if (data != null) {
                            // 数据纠正
                            NetflowData correctedData = dataCorrectionService.correctData(data);
                            if (correctedData.getIsCorrected() == 1) {
                                correctedRecords++;
                            }
                            
                            dataList.add(correctedData);
                            successRecords++;
                            
                            // 批量插入
                            if (dataList.size() >= batchSize) {
                                netflowDao.batchInsert(dataList);
                                log.debug("批量插入 {} 条记录", dataList.size());
                                dataList.clear();
                            }
                        } else {
                            failedRecords++;
                        }
                    } catch (Exception e) {
                        failedRecords++;
                        log.warn("解析第 {} 行数据失败: {}", totalRecords, e.getMessage());
                    }
                }
                
                // 插入剩余数据
                if (!dataList.isEmpty()) {
                    netflowDao.batchInsert(dataList);
                    log.debug("插入剩余 {} 条记录", dataList.size());
                }
                
                long processingTime = System.currentTimeMillis() - startTime;
                
                log.info("CSV文件导入完成。总记录数: {}, 成功: {}, 失败: {}, 纠正: {}, 耗时: {}ms",
                        totalRecords, successRecords, failedRecords, correctedRecords, processingTime);
                
                return resultBuilder
                        .success(true)
                        .totalRecords(totalRecords)
                        .successRecords(successRecords)
                        .failedRecords(failedRecords)
                        .correctedRecords(correctedRecords)
                        .processingTimeMs(processingTime)
                        .build();
                        
            }
        } catch (IOException e) {
            String errorMsg = "读取CSV文件失败: " + e.getMessage();
            log.error(errorMsg, e);
            return resultBuilder
                    .errorMessage(errorMsg)
                    .processingTimeMs(System.currentTimeMillis() - startTime)
                    .build();
        } catch (Exception e) {
            String errorMsg = "导入过程发生异常: " + e.getMessage();
            log.error(errorMsg, e);
            return resultBuilder
                    .errorMessage(errorMsg)
                    .processingTimeMs(System.currentTimeMillis() - startTime)
                    .build();
        }
    }
    
    /**
     * 解析CSV记录
     */
    private NetflowData parseCSVRecord(CSVRecord record) {
        try {
            // 获取基本五元组数据
            String sourceIp = getStringValue(record, "source_ip", "src_ip", "sourceip");
            String destIp = getStringValue(record, "dest_ip", "dst_ip", "destip", "destination_ip");
            String sourcePortStr = getStringValue(record, "source_port", "src_port", "sourceport");
            String destPortStr = getStringValue(record, "dest_port", "dst_port", "destport", "destination_port");
            String startTimeStr = getStringValue(record, "start_time", "starttime", "time", "timestamp");
            
            // 验证必需字段
            if (sourceIp == null || destIp == null || sourcePortStr == null || 
                destPortStr == null || startTimeStr == null) {
                log.warn("记录缺少必需字段: {}", record);
                return null;
            }
            
            // 验证IP格式
            if (!isValidIp(sourceIp) || !isValidIp(destIp)) {
                log.warn("IP地址格式不正确: sourceIp={}, destIp={}", sourceIp, destIp);
                return null;
            }
            
            // 解析端口
            Integer sourcePort = parsePort(sourcePortStr);
            Integer destPort = parsePort(destPortStr);
            if (sourcePort == null || destPort == null) {
                log.warn("端口格式不正确: sourcePort={}, destPort={}", sourcePortStr, destPortStr);
                return null;
            }
            
            // 解析时间
            LocalDateTime startTime = parseDateTime(startTimeStr);
            if (startTime == null) {
                log.warn("时间格式不正确: {}", startTimeStr);
                return null;
            }
            
            // 获取可选字段
            String protocol = getStringValue(record, "protocol", "proto");
            if (protocol == null) {
                protocol = "TCP"; // 默认协议
            }
            
            Long bytesSent = parseLong(getStringValue(record, "bytes", "bytes_sent", "size"), 0L);
            Integer packetsSent = parseInt(getStringValue(record, "packets", "packets_sent", "count"), 0);
            Integer duration = parseInt(getStringValue(record, "duration", "time_duration"), 0);
            
            return NetflowData.builder()
                    .sourceIp(sourceIp)
                    .destIp(destIp)
                    .sourcePort(sourcePort)
                    .destPort(destPort)
                    .startTime(startTime)
                    .protocol(protocol.toUpperCase())
                    .bytesSent(bytesSent)
                    .packetsSent(packetsSent)
                    .duration(duration)
                    .isCorrected(0)
                    .originalSourceIp("")
                    .originalDestIp("")
                    .originalSourcePort(0)
                    .originalDestPort(0)
                    .createdAt(LocalDateTime.now())
                    .build();
                    
        } catch (Exception e) {
            log.error("解析CSV记录失败: {}", e.getMessage());
            return null;
        }
    }
    
    /**
     * 获取字符串值（支持多个可能的列名）
     */
    private String getStringValue(CSVRecord record, String... possibleNames) {
        for (String name : possibleNames) {
            try {
                if (record.isMapped(name)) {
                    String value = record.get(name);
                    if (value != null && !value.trim().isEmpty()) {
                        return value.trim();
                    }
                }
            } catch (Exception e) {
                // 继续尝试下一个名称
            }
        }
        return null;
    }
    
    /**
     * 验证IP地址格式
     */
    private boolean isValidIp(String ip) {
        return IP_PATTERN.matcher(ip).matches();
    }
    
    /**
     * 解析端口号
     */
    private Integer parsePort(String portStr) {
        try {
            int port = Integer.parseInt(portStr);
            return (port >= 0 && port <= 65535) ? port : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }
    
    /**
     * 解析时间
     */
    private LocalDateTime parseDateTime(String timeStr) {
        for (DateTimeFormatter formatter : DATE_FORMATTERS) {
            try {
                return LocalDateTime.parse(timeStr, formatter);
            } catch (DateTimeParseException e) {
                // 继续尝试下一个格式
            }
        }
        
        // 尝试解析Unix时间戳
        try {
            long timestamp = Long.parseLong(timeStr);
            return LocalDateTime.ofEpochSecond(timestamp, 0, java.time.ZoneOffset.UTC);
        } catch (NumberFormatException e) {
            return null;
        }
    }
    
    /**
     * 解析长整型
     */
    private Long parseLong(String str, Long defaultValue) {
        if (str == null) return defaultValue;
        try {
            return Long.parseLong(str);
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }
    
    /**
     * 解析整型
     */
    private Integer parseInt(String str, Integer defaultValue) {
        if (str == null) return defaultValue;
        try {
            return Integer.parseInt(str);
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }
}