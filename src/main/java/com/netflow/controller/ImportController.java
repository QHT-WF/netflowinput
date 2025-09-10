package com.netflow.controller;

import com.netflow.dto.ImportResult;
import com.netflow.service.CsvImportService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;

/**
 * 数据导入控制器
 * 
 * @author Netflow Team
 */
@Slf4j
@RestController
@RequestMapping("/api/import")
public class ImportController {
    
    @Autowired
    private CsvImportService csvImportService;
    
    /**
     * 上传并导入CSV文件
     */
    @PostMapping("/upload")
    public ResponseEntity<Map<String, Object>> uploadAndImport(@RequestParam("file") MultipartFile file) {
        Map<String, Object> response = new HashMap<>();
        
        if (file.isEmpty()) {
            response.put("success", false);
            response.put("message", "上传文件不能为空");
            return ResponseEntity.badRequest().body(response);
        }
        
        // 检查文件类型
        String fileName = file.getOriginalFilename();
        if (fileName == null || !fileName.toLowerCase().endsWith(".csv")) {
            response.put("success", false);
            response.put("message", "只支持CSV格式文件");
            return ResponseEntity.badRequest().body(response);
        }
        
        try {
            // 创建临时目录
            Path tempDir = Paths.get("temp");
            if (!Files.exists(tempDir)) {
                Files.createDirectories(tempDir);
            }
            
            // 保存上传的文件
            String tempFileName = System.currentTimeMillis() + "_" + fileName;
            Path tempFile = tempDir.resolve(tempFileName);
            file.transferTo(tempFile.toFile());
            
            log.info("文件上传成功: {}", tempFile);
            
            // 导入数据
            ImportResult result = csvImportService.importCsvFile(tempFile.toString());
            
            // 删除临时文件
            try {
                Files.deleteIfExists(tempFile);
            } catch (IOException e) {
                log.warn("删除临时文件失败: {}", e.getMessage());
            }
            
            response.put("success", result.isSuccess());
            response.put("data", result);
            
            if (result.isSuccess()) {
                response.put("message", "文件导入成功");
                return ResponseEntity.ok(response);
            } else {
                response.put("message", "文件导入失败: " + result.getErrorMessage());
                return ResponseEntity.internalServerError().body(response);
            }
            
        } catch (IOException e) {
            log.error("文件上传失败", e);
            response.put("success", false);
            response.put("message", "文件上传失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(response);
        } catch (Exception e) {
            log.error("导入过程发生异常", e);
            response.put("success", false);
            response.put("message", "导入失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(response);
        }
    }
    
    /**
     * 通过文件路径导入CSV文件
     */
    @PostMapping("/file")
    public ResponseEntity<Map<String, Object>> importFromFile(@RequestBody Map<String, String> request) {
        Map<String, Object> response = new HashMap<>();
        
        String filePath = request.get("filePath");
        if (filePath == null || filePath.trim().isEmpty()) {
            response.put("success", false);
            response.put("message", "文件路径不能为空");
            return ResponseEntity.badRequest().body(response);
        }
        
        // 检查文件是否存在
        File file = new File(filePath);
        if (!file.exists()) {
            response.put("success", false);
            response.put("message", "文件不存在: " + filePath);
            return ResponseEntity.badRequest().body(response);
        }
        
        if (!file.isFile()) {
            response.put("success", false);
            response.put("message", "指定路径不是文件: " + filePath);
            return ResponseEntity.badRequest().body(response);
        }
        
        try {
            log.info("开始导入文件: {}", filePath);
            ImportResult result = csvImportService.importCsvFile(filePath);
            
            response.put("success", result.isSuccess());
            response.put("data", result);
            
            if (result.isSuccess()) {
                response.put("message", "文件导入成功");
                return ResponseEntity.ok(response);
            } else {
                response.put("message", "文件导入失败: " + result.getErrorMessage());
                return ResponseEntity.internalServerError().body(response);
            }
            
        } catch (Exception e) {
            log.error("导入过程发生异常", e);
            response.put("success", false);
            response.put("message", "导入失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(response);
        }
    }
    
    /**
     * 获取导入状态信息
     */
    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> getImportStatus() {
        Map<String, Object> response = new HashMap<>();
        
        try {
            // 这里可以添加导入状态的查询逻辑
            // 比如正在进行的导入任务、历史导入记录等
            
            response.put("success", true);
            response.put("message", "状态查询成功");
            response.put("data", Map.of(
                "status", "ready",
                "supportedFormats", new String[]{"CSV"},
                "maxFileSize", "100MB"
            ));
            
            return ResponseEntity.ok(response);
            
        } catch (Exception e) {
            log.error("查询导入状态失败", e);
            response.put("success", false);
            response.put("message", "查询失败: " + e.getMessage());
            return ResponseEntity.internalServerError().body(response);
        }
    }
}