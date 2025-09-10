package com.netflow.controller;

import com.netflow.dto.ScanAnalysisResult;
import com.netflow.dto.BruteForceAnalysisResult;
import com.netflow.service.SecurityAnalysisService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 安全分析控制器
 * 
 * @author Netflow Team
 */
@Slf4j
@RestController
@RequestMapping("/api/analysis")
public class SecurityAnalysisController {
    
    @Autowired
    private SecurityAnalysisService securityAnalysisService;
    
    /**
     * 查询扫描行为
     */
    @GetMapping("/scan")
    public ResponseEntity<Map<String, Object>> analyzeScanBehavior(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime startTime,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime endTime) {
        
        Map<String, Object> response = new HashMap<>();
        
        try {
            // 设置默认时间范围（最近24小时）
            if (startTime == null) {
                startTime = LocalDateTime.now().minusDays(1);
            }
            if (endTime == null) {
                endTime = LocalDateTime.now();
            }
            
            log.info("查询扫描行为，时间范围: {} - {}", startTime, endTime);
            
            List<ScanAnalysisResult> results = securityAnalysisService.analyzeScanBehavior(startTime, endTime);
            
            response.put("success", true);
            response.put("message", "扫描行为分析完成");
            response.put("data", results);
            response.put("total", results.size());
            response.put("startTime", startTime);
            response.put("endTime", endTime);
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("扫描行为分析失败", e);
            response.put("success", false);
            response.put("message", "分析失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(response);
        }
    }
    
    /**
     * 查询暴力破解行为
     */
    @GetMapping("/brute-force")
    public ResponseEntity<Map<String, Object>> analyzeBruteForceAttacks(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime startTime,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime endTime) {
        
        Map<String, Object> response = new HashMap<>();
        
        try {
            // 设置默认时间范围（最近24小时）
            if (startTime == null) {
                startTime = LocalDateTime.now().minusDays(1);
            }
            if (endTime == null) {
                endTime = LocalDateTime.now();
            }
            
            log.info("查询暴力破解行为，时间范围: {} - {}", startTime, endTime);
            
            List<BruteForceAnalysisResult> results = securityAnalysisService.analyzeBruteForceAttacks(startTime, endTime);
            
            response.put("success", true);
            response.put("message", "暴力破解行为分析完成");
            response.put("data", results);
            response.put("total", results.size());
            response.put("startTime", startTime);
            response.put("endTime", endTime);
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("暴力破解行为分析失败", e);
            response.put("success", false);
            response.put("message", "分析失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(response);
        }
    }
    
    /**
     * 获取指定IP的暴力破解详情
     */
    @GetMapping("/brute-force/{sourceIp}")
    public ResponseEntity<Map<String, Object>> getBruteForceDetails(
            @PathVariable String sourceIp,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime startTime,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime endTime) {
        
        Map<String, Object> response = new HashMap<>();
        
        try {
            // 设置默认时间范围（最近24小时）
            if (startTime == null) {
                startTime = LocalDateTime.now().minusDays(1);
            }
            if (endTime == null) {
                endTime = LocalDateTime.now();
            }
            
            log.info("查询IP {} 的暴力破解详情", sourceIp);
            
            Map<String, Object> details = securityAnalysisService.getBruteForceDetails(sourceIp, startTime, endTime);
            
            response.put("success", true);
            response.put("message", "暴力破解详情查询成功");
            response.put("data", details);
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("暴力破解详情查询失败", e);
            response.put("success", false);
            response.put("message", "查询失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(response);
        }
    }
    
    /**
     * 获取安全威胁汇总报告
     */
    @GetMapping("/threat-summary")
    public ResponseEntity<Map<String, Object>> getSecurityThreatSummary(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime startTime,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime endTime) {
        
        Map<String, Object> response = new HashMap<>();
        
        try {
            // 设置默认时间范围（最近24小时）
            if (startTime == null) {
                startTime = LocalDateTime.now().minusDays(1);
            }
            if (endTime == null) {
                endTime = LocalDateTime.now();
            }
            
            log.info("生成安全威胁汇总报告");
            
            Map<String, Object> summary = securityAnalysisService.getSecurityThreatSummary(startTime, endTime);
            
            response.put("success", true);
            response.put("message", "安全威胁汇总报告生成成功");
            response.put("data", summary);
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("安全威胁汇总报告生成失败", e);
            response.put("success", false);
            response.put("message", "报告生成失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(response);
        }
    }
    
    /**
     * 识别高危IP
     */
    @GetMapping("/high-risk-ips")
    public ResponseEntity<Map<String, Object>> identifyHighRiskIps(
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime startTime,
            @RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE_TIME) LocalDateTime endTime) {
        
        Map<String, Object> response = new HashMap<>();
        
        try {
            // 设置默认时间范围（最近24小时）
            if (startTime == null) {
                startTime = LocalDateTime.now().minusDays(1);
            }
            if (endTime == null) {
                endTime = LocalDateTime.now();
            }
            
            log.info("识别高危IP地址");
            
            List<Map<String, Object>> highRiskIps = securityAnalysisService.identifyHighRiskIps(startTime, endTime);
            
            response.put("success", true);
            response.put("message", "高危IP识别完成");
            response.put("data", highRiskIps);
            response.put("total", highRiskIps.size());
            response.put("startTime", startTime);
            response.put("endTime", endTime);
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("高危IP识别失败", e);
            response.put("success", false);
            response.put("message", "识别失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(response);
        }
    }
}