package com.netflow.controller;

import com.netflow.dao.NetflowDao;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

/**
 * 系统信息控制器
 * 
 * @author Netflow Team
 */
@Slf4j
@RestController
@RequestMapping("/api/system")
public class SystemController {
    
    @Autowired
    private NetflowDao netflowDao;
    
    /**
     * 获取系统状态信息
     */
    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> getSystemStatus() {
        Map<String, Object> response = new HashMap<>();
        
        try {
            Map<String, Object> statusData = new HashMap<>();
            
            // 数据统计
            long totalRecords = netflowDao.countTotal();
            long correctedRecords = netflowDao.countCorrected();
            
            statusData.put("totalRecords", totalRecords);
            statusData.put("correctedRecords", correctedRecords);
            statusData.put("correctionRate", totalRecords > 0 ? 
                Math.round((double) correctedRecords / totalRecords * 100 * 100.0) / 100.0 : 0.0);
            
            // 系统信息
            statusData.put("systemTime", java.time.LocalDateTime.now());
            statusData.put("javaVersion", System.getProperty("java.version"));
            statusData.put("applicationVersion", "1.0.0");
            
            response.put("success", true);
            response.put("message", "系统状态查询成功");
            response.put("data", statusData);
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("系统状态查询失败", e);
            response.put("success", false);
            response.put("message", "查询失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(response);
        }
    }
    
    /**
     * 健康检查接口
     */
    @GetMapping("/health")
    public ResponseEntity<Map<String, Object>> healthCheck() {
        Map<String, Object> response = new HashMap<>();
        
        try {
            // 检查数据库连接
            netflowDao.countTotal();
            
            response.put("status", "UP");
            response.put("timestamp", java.time.LocalDateTime.now());
            response.put("database", "UP");
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("健康检查失败", e);
            response.put("status", "DOWN");
            response.put("timestamp", java.time.LocalDateTime.now());
            response.put("database", "DOWN");
            response.put("error", e.getMessage());
            
            return ResponseEntity.internalServerError().body(response);
        }
    }
    
    /**
     * 获取API文档
     */
    @GetMapping("/api-docs")
    public ResponseEntity<Map<String, Object>> getApiDocs() {
        Map<String, Object> response = new HashMap<>();
        
        Map<String, Object> apiDocs = new HashMap<>();
        
        // 导入接口
        apiDocs.put("导入接口", Map.of(
            "POST /api/import/upload", "上传CSV文件并导入",
            "POST /api/import/file", "通过文件路径导入CSV文件",
            "GET /api/import/status", "获取导入状态"
        ));
        
        // 分析接口
        apiDocs.put("分析接口", Map.of(
            "GET /api/analysis/scan", "查询扫描行为",
            "GET /api/analysis/brute-force", "查询暴力破解行为",
            "GET /api/analysis/brute-force/{sourceIp}", "获取指定IP的暴力破解详情",
            "GET /api/analysis/threat-summary", "获取安全威胁汇总报告",
            "GET /api/analysis/high-risk-ips", "识别高危IP"
        ));
        
        // 系统接口
        apiDocs.put("系统接口", Map.of(
            "GET /api/system/status", "获取系统状态",
            "GET /api/system/health", "健康检查",
            "GET /api/system/api-docs", "获取API文档"
        ));
        
        response.put("success", true);
        response.put("message", "API文档获取成功");
        response.put("data", apiDocs);
        
        return ResponseEntity.ok(response);
    }
}