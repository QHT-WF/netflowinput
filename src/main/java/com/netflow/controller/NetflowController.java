package com.netflow.controller;

import com.netflow.dao.NetflowDao;
import com.netflow.dto.ImportResult;
import com.netflow.service.CsvImportService;
import com.netflow.vo.ResponseEntity;
import lombok.extern.slf4j.Slf4j;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import javax.annotation.Resource;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;

/**
 * Netflow数据处理控制器
 */
@Slf4j
@RestController
@RequestMapping("/api/netflow")
public class NetflowController {
    
    @Resource
    private CsvImportService csvImportService;
    
    @Resource
    private NetflowDao netflowDao;

    /**
     * 上传并导入CSV文件
     */
    @PostMapping("/upload")
    public ResponseEntity uploadCsv(@RequestParam("file") MultipartFile file) {
        // 判空
        if (file.isEmpty()) {
            return ResponseEntity.fail("上传文件不能为空");
        }
        // 格式判断
        String fileName = file.getOriginalFilename();
        if (fileName == null || !fileName.toLowerCase().endsWith(".csv")) {
            return ResponseEntity.fail("只支持CSV格式文件");
        }
        
        try {
            // 临时目录
            Path tempDir = Paths.get("D://temp");
            if (!Files.exists(tempDir)) {
                Files.createDirectories(tempDir);
            }
            
            // 保存文件
            String tempFileName = System.currentTimeMillis() + "_" + fileName;
            Path tempFile = tempDir.resolve(tempFileName);
            file.transferTo(tempFile.toFile());
            
            // 导入数据
            ImportResult result = csvImportService.importCsvFile(tempFile.toString());
            
            // 删除临时文件
            try {
                Files.deleteIfExists(tempFile);
            } catch (IOException e) {
                log.warn("删除临时文件失败: {}", e.getMessage());
            }
            
            return ResponseEntity.success(result.getMessage());

        } catch (Exception e) {
            log.error("导入失败", e);
            return ResponseEntity.fail("导入失败: " + e.getMessage());
        }
    }
    
    /**
     * 查询最近扫描行为IP列表（最近24小时）
     */
    @GetMapping("/scan-ips")
    public ResponseEntity getScanIPs() {
        try {
            List<String> scanIPs = netflowDao.findRecentScanIPs();
            return ResponseEntity.success(scanIPs);
        } catch (Exception e) {
            log.error("查询最近扫描IP失败", e);
            return ResponseEntity.fail("查询失败: " + e.getMessage());
        }
    }
    
    /**
     * 查询最近暴力破解IP列表（最近24小时）
     */
    @GetMapping("/brute-force-ips")
    public ResponseEntity getBruteForceIPs() {
        try {
            List<String> bruteForceIPs = netflowDao.findRecentBruteForceIPs();
            return ResponseEntity.success(bruteForceIPs);
        } catch (Exception e) {
            log.error("查询最近暴力破解IP失败", e);
            return ResponseEntity.fail("查询失败: " + e.getMessage());
        }
    }
    
    /**
     * 查询最近暴力破解IP的目标详情（最近24小时）
     */
    @GetMapping("/brute-force-targets")
    public ResponseEntity getBruteForceTargets() {
        try {
            List<Map<String, Object>> targets = netflowDao.getRecentBruteForceTargetDetails();
            return ResponseEntity.success(targets);
        } catch (Exception e) {
            log.error("查询最近暴力破解目标失败", e);
            return ResponseEntity.fail("查询失败: " + e.getMessage());
        }
    }
    
    /**
     * 获取数据统计信息
     */
    @GetMapping("/stats")
    public ResponseEntity getStats() {
        try {
            long totalRecords = netflowDao.countTotal();
            return ResponseEntity.success(totalRecords);
        } catch (Exception e) {
            log.error("查询统计信息失败", e);
            return ResponseEntity.fail("查询失败: " + e.getMessage());
        }
    }
}