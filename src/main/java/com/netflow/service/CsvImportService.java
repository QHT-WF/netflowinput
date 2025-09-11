package com.netflow.service;

import com.netflow.dao.NetflowDao;
import com.netflow.dto.ImportResult;
import com.netflow.entity.NetflowData;
import com.netflow.service.DataCorrectionService;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVParser;
import org.apache.commons.csv.CSVRecord;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.annotation.Resource;
import java.io.FileReader;
import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;

/**
 * CSV导入服务
 * 原始字段名直接导入
 */
@Slf4j
@Service
public class CsvImportService {
    
    @Resource
    private NetflowDao netflowDao;
    
    @Resource
    private DataCorrectionService dataCorrectionService;
    
    @Value("${app.csv.batch-size:1000}")
    private int batchSize;
    
    /**
     * 导入CSV文件
     */
    public ImportResult importCsvFile(String filePath) {
        log.info("开始导入CSV文件: {}", filePath);
        
        LocalDateTime startTime = LocalDateTime.now();
        long totalProcessed = 0;
        long totalInserted = 0;
        long totalErrors = 0;
        
        try (FileReader reader = new FileReader(filePath);
             CSVParser parser = CSVFormat.DEFAULT.withFirstRecordAsHeader().parse(reader)) {
            // 批量插入数据
            List<NetflowData> batch = new ArrayList<>();
            
            log.info("检测到CSV头部字段: {}", parser.getHeaderNames());
            
            for (CSVRecord record : parser) {
                try {
                    // 解析数据
                    NetflowData data = parseRecord(record);
                    if (data != null) {
                        batch.add(data);
                        
                        if (batch.size() >= batchSize) {
                            // 批量数据纠正
                            dataCorrectionService.correctDataBatch(batch);
                            // 纠正后插入数据
                            int inserted = netflowDao.batchInsert(batch);
                            totalInserted += inserted;
                            batch.clear();
                            log.info("已处理 {} 条记录，成功插入 {} 条", totalProcessed + batchSize, totalInserted);
                        }
                    }
                } catch (Exception e) {
                    log.error("解析第 {} 行数据时发生错误: {}", record.getRecordNumber(), e.getMessage());
                    totalErrors++;
                }
                totalProcessed++;
            }
            
            // 处理最后一批数据
            if (!batch.isEmpty()) {
                // 批量数据纠正
                dataCorrectionService.correctDataBatch(batch);
                
                int inserted = netflowDao.batchInsert(batch);
                totalInserted += inserted;
            }
            
            String message = String.format("导入完成：总计 %d 条，成功 %d 条，错误 %d 条", 
                                          totalProcessed, totalInserted, totalErrors);
            
            log.info("CSV文件导入完成: {}", message);
            
            return ImportResult.builder()
                    .fileName(filePath)
                    .startTime(startTime)
                    .endTime(LocalDateTime.now())
                    .totalRecords(totalProcessed)
                    .successRecords(totalInserted)
                    .errorRecords(totalErrors)
                    .success(true)
                    .message(message)
                    .build();
            
        } catch (IOException e) {
            String errorMsg = "读取CSV文件失败: " + e.getMessage();
            log.error(errorMsg, e);
            return ImportResult.builder()
                    .fileName(filePath)
                    .startTime(startTime)
                    .endTime(LocalDateTime.now())
                    .success(false)
                    .message(errorMsg)
                    .build();
        } catch (Exception e) {
            String errorMsg = "导入过程发生异常: " + e.getMessage();
            log.error(errorMsg, e);
            return ImportResult.builder()
                    .fileName(filePath)
                    .startTime(startTime)
                    .endTime(LocalDateTime.now())
                    .success(false)
                    .message(errorMsg)
                    .build();
        }
    }
    
    /**
     * 解析CSV记录为NetflowData对象
     */
    private NetflowData parseRecord(CSVRecord record) {
        try {
            NetflowData.NetflowDataBuilder builder = NetflowData.builder();
            
            // 解析流量统计字段
            builder.IN_BYTES(parseLong(record, "IN_BYTES"));
            builder.IN_PKTS(parseInteger(record, "IN_PKTS"));
            builder.OUT_BYTES(parseLong(record, "OUT_BYTES"));
            builder.OUT_PKTS(parseInteger(record, "OUT_PKTS"));
            
            // 解析IP和端口字段
            builder.IP_SRC_ADDR(parseString(record, "IP_SRC_ADDR"));
            builder.IP_DST_ADDR(parseString(record, "IP_DST_ADDR"));
            builder.L4_SRC_PORT(parseInteger(record, "L4_SRC_PORT"));
            builder.L4_DST_PORT(parseInteger(record, "L4_DST_PORT"));
            
            // 解析协议字段
            builder.PROTOCOL(parseProtocol(record, "PROTOCOL"));
            
            // 解析服务类型和标志字段
            builder.TOS(parseInteger(record, "TOS"));
            builder.DST_TOS(parseInteger(record, "DST_TOS"));
            builder.TCP_FLAGS(parseInteger(record, "TCP_FLAGS"));
            
            // 解析时间字段
            builder.start_time(parseDateTime(record, "start_time"));
            builder.end_time(parseDateTime(record, "end_time"));
            
            // 解析地理位置字段
            builder.src_region(parseString(record, "src_region"));
            builder.dst_region(parseString(record, "dst_region"));
            builder.src_group(parseInteger(record, "src_group"));
            builder.dst_group(parseInteger(record, "dst_group"));
            builder.area(parseString(record, "area"));
            
            // 解析采样和用户字段
            builder.FLOW_SAMPLER_ID(parseString(record, "FLOW_SAMPLER_ID"));
            builder.user_scope(parseInteger(record, "user_scope"));
            
            return builder.build();
            
        } catch (Exception e) {
            log.error("解析记录失败: {}", e.getMessage());
            return null;
        }
    }
    
    /**
     * 解析字符串字段
     */
    private String parseString(CSVRecord record, String fieldName) {
        try {
            String value = record.get(fieldName);
            return (value != null && !value.trim().isEmpty()) ? value.trim() : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
    
    /**
     * 解析整数字段
     */
    private Integer parseInteger(CSVRecord record, String fieldName) {
        try {
            String value = record.get(fieldName);
            return (value != null && !value.trim().isEmpty()) ? Integer.parseInt(value.trim()) : null;
        } catch (Exception e) {
            return null;
        }
    }
    
    /**
     * 解析长整数字段
     */
    private Long parseLong(CSVRecord record, String fieldName) {
        try {
            String value = record.get(fieldName);
            return (value != null && !value.trim().isEmpty()) ? Long.parseLong(value.trim()) : null;
        } catch (Exception e) {
            return null;
        }
    }
    
    /**
     * 解析协议字段
     */
    private Integer parseProtocol(CSVRecord record, String fieldName) {
        try {
            String value = record.get(fieldName);
            if (value == null || value.trim().isEmpty()) return 6;
            
            value = value.trim().toUpperCase();
            try {
                return Integer.parseInt(value);
            } catch (NumberFormatException e) {
                switch (value) {
                    case "ICMP": return 1;
                    case "TCP": return 6;
                    case "UDP": return 17;
                    default: return 6;
                }
            }
        } catch (Exception e) {
            return 6;
        }
    }
    
    /**
     * 解析日期时间字段
     */
    private LocalDateTime parseDateTime(CSVRecord record, String fieldName) {
        try {
            String value = record.get(fieldName);
            if (value == null || value.trim().isEmpty()) return null;
            // 时间格式 yyyy/MM/dd HH:mm:ss
            return LocalDateTime.parse(value.trim(),DateTimeFormatter.ofPattern("yyyy/MM/dd HH:mm:ss"));
        } catch (Exception e) {
            return null;
        }
    }
}