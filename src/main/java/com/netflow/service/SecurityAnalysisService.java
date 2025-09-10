package com.netflow.service;

import com.netflow.dao.NetflowDao;
import com.netflow.dto.ScanAnalysisResult;
import com.netflow.dto.BruteForceAnalysisResult;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.*;
import java.util.stream.Collectors;

/**
 * 安全分析服务
 * 负责识别扫描和暴力破解行为
 * 
 * @author Netflow Team
 */
@Slf4j
@Service
public class SecurityAnalysisService {
    
    @Autowired
    private NetflowDao netflowDao;
    
    /**
     * 分析扫描行为
     * 扫描特征：
     * 1. 短时间内连接大量不同的IP地址
     * 2. 短时间内扫描大量不同的端口
     * 3. 连接数量异常多但每个连接持续时间很短
     */
    public List<ScanAnalysisResult> analyzeScanBehavior(LocalDateTime startTime, LocalDateTime endTime) {
        log.info("开始分析扫描行为，时间范围: {} - {}", startTime, endTime);
        
        // 扫描判断条件
        int minTargetIps = 10;      // 至少扫描10个不同IP
        int minTargetPorts = 5;     // 或至少扫描5个不同端口
        
        List<ScanAnalysisResult> results = netflowDao.findScanBehavior(startTime, endTime, minTargetIps, minTargetPorts);
        
        // 为每个扫描结果补充详细信息
        for (ScanAnalysisResult result : results) {
            try {
                List<Map<String, Object>> targets = netflowDao.getScanTargets(
                        result.getSourceIp(), startTime, endTime);
                
                if (!targets.isEmpty()) {
                    Map<String, Object> target = targets.get(0);
                    
                    // 解析目标IP列表
                    Object targetIpsObj = target.get("target_ips");
                    if (targetIpsObj instanceof String[]) {
                        result.setTargetIps(Arrays.asList((String[]) targetIpsObj));
                    }
                    
                    // 解析目标端口列表
                    Object targetPortsObj = target.get("target_ports");
                    if (targetPortsObj instanceof Integer[]) {
                        Integer[] portArray = (Integer[]) targetPortsObj;
                        result.setTargetPorts(Arrays.asList(portArray));
                    }
                }
            } catch (Exception e) {
                log.warn("获取扫描目标详情失败: {}", e.getMessage());
            }
        }
        
        log.info("扫描行为分析完成，发现 {} 个可疑扫描IP", results.size());
        return results;
    }
    
    /**
     * 分析暴力破解行为
     * 暴力破解特征：
     * 1. 对特定IP的特定端口进行大量连接尝试
     * 2. 主要针对SSH(22)、RDP(3389)、FTP(21)等认证端口
     * 3. 短时间内连接频率异常高
     */
    public List<BruteForceAnalysisResult> analyzeBruteForceAttacks(LocalDateTime startTime, LocalDateTime endTime) {
        log.info("开始分析暴力破解行为，时间范围: {} - {}", startTime, endTime);
        
        // 暴力破解判断条件
        int minAttempts = 20; // 至少20次尝试才认为是暴力破解
        
        List<BruteForceAnalysisResult> results = netflowDao.findBruteForceAttacks(startTime, endTime, minAttempts);
        
        log.info("暴力破解行为分析完成，发现 {} 个暴力破解事件", results.size());
        return results;
    }
    
    /**
     * 获取指定IP的暴力破解目标详情
     */
    public Map<String, Object> getBruteForceDetails(String sourceIp, LocalDateTime startTime, LocalDateTime endTime) {
        log.info("获取IP {} 的暴力破解详情", sourceIp);
        
        List<Map<String, Object>> targets = netflowDao.getBruteForceTargets(sourceIp, startTime, endTime);
        
        Map<String, Object> result = new HashMap<>();
        result.put("sourceIp", sourceIp);
        result.put("targets", targets);
        
        // 统计信息
        long totalAttempts = targets.stream()
                .mapToLong(target -> ((Number) target.get("attempt_count")).longValue())
                .sum();
        
        Set<String> uniqueIps = targets.stream()
                .map(target -> (String) target.get("dest_ip"))
                .collect(Collectors.toSet());
        
        Set<Integer> uniquePorts = targets.stream()
                .map(target -> ((Number) target.get("dest_port")).intValue())
                .collect(Collectors.toSet());
        
        result.put("totalAttempts", totalAttempts);
        result.put("targetIpCount", uniqueIps.size());
        result.put("targetPortCount", uniquePorts.size());
        result.put("targetIps", new ArrayList<>(uniqueIps));
        result.put("targetPorts", new ArrayList<>(uniquePorts));
        
        return result;
    }
    
    /**
     * 获取安全威胁汇总报告
     */
    public Map<String, Object> getSecurityThreatSummary(LocalDateTime startTime, LocalDateTime endTime) {
        log.info("生成安全威胁汇总报告，时间范围: {} - {}", startTime, endTime);
        
        Map<String, Object> summary = new HashMap<>();
        
        // 扫描行为统计
        List<ScanAnalysisResult> scanResults = analyzeScanBehavior(startTime, endTime);
        summary.put("scanAttackCount", scanResults.size());
        
        // 提取扫描IP列表
        List<String> scanIps = scanResults.stream()
                .map(ScanAnalysisResult::getSourceIp)
                .distinct()
                .collect(Collectors.toList());
        summary.put("scanIps", scanIps);
        
        // 暴力破解统计
        List<BruteForceAnalysisResult> bruteForceResults = analyzeBruteForceAttacks(startTime, endTime);
        summary.put("bruteForceAttackCount", bruteForceResults.size());
        
        // 提取暴力破解IP列表
        List<String> bruteForceIps = bruteForceResults.stream()
                .map(BruteForceAnalysisResult::getSourceIp)
                .distinct()
                .collect(Collectors.toList());
        summary.put("bruteForceIps", bruteForceIps);
        
        // 受攻击的目标统计
        Set<String> attackedTargets = bruteForceResults.stream()
                .map(BruteForceAnalysisResult::getDestIp)
                .collect(Collectors.toSet());
        summary.put("attackedTargetCount", attackedTargets.size());
        summary.put("attackedTargets", new ArrayList<>(attackedTargets));
        
        // 被攻击的端口统计
        Map<Integer, Long> portAttackCount = bruteForceResults.stream()
                .collect(Collectors.groupingBy(
                        BruteForceAnalysisResult::getDestPort,
                        Collectors.counting()
                ));
        summary.put("mostAttackedPorts", portAttackCount);
        
        // 综合威胁IP（既扫描又暴力破解的IP）
        Set<String> threatIps = new HashSet<>(scanIps);
        threatIps.retainAll(bruteForceIps);
        summary.put("comprehensiveThreatIps", new ArrayList<>(threatIps));
        
        // 时间统计
        summary.put("analysisStartTime", startTime);
        summary.put("analysisEndTime", endTime);
        summary.put("reportGeneratedAt", LocalDateTime.now());
        
        log.info("安全威胁汇总报告生成完成");
        return summary;
    }
    
    /**
     * 识别高危IP（综合评分）
     */
    public List<Map<String, Object>> identifyHighRiskIps(LocalDateTime startTime, LocalDateTime endTime) {
        log.info("识别高危IP地址");
        
        List<ScanAnalysisResult> scanResults = analyzeScanBehavior(startTime, endTime);
        List<BruteForceAnalysisResult> bruteForceResults = analyzeBruteForceAttacks(startTime, endTime);
        
        Map<String, Map<String, Object>> ipRiskMap = new HashMap<>();
        
        // 处理扫描行为
        for (ScanAnalysisResult scan : scanResults) {
            String ip = scan.getSourceIp();
            Map<String, Object> riskInfo = ipRiskMap.computeIfAbsent(ip, k -> new HashMap<>());
            
            riskInfo.put("ip", ip);
            riskInfo.put("hasScanBehavior", true);
            riskInfo.put("scanTargetIps", scan.getUniqueDestIps());
            riskInfo.put("scanTargetPorts", scan.getUniqueDestPorts());
            riskInfo.put("scanConnections", scan.getTotalConnections());
            
            // 扫描评分
            int scanScore = calculateScanRiskScore(scan);
            riskInfo.put("scanRiskScore", scanScore);
        }
        
        // 处理暴力破解行为
        Map<String, List<BruteForceAnalysisResult>> bruteForceByIp = bruteForceResults.stream()
                .collect(Collectors.groupingBy(BruteForceAnalysisResult::getSourceIp));
        
        for (Map.Entry<String, List<BruteForceAnalysisResult>> entry : bruteForceByIp.entrySet()) {
            String ip = entry.getKey();
            List<BruteForceAnalysisResult> attacks = entry.getValue();
            
            Map<String, Object> riskInfo = ipRiskMap.computeIfAbsent(ip, k -> new HashMap<>());
            riskInfo.put("ip", ip);
            riskInfo.put("hasBruteForceBehavior", true);
            riskInfo.put("bruteForceTargets", attacks.size());
            
            long totalAttempts = attacks.stream()
                    .mapToLong(BruteForceAnalysisResult::getAttemptCount)
                    .sum();
            riskInfo.put("totalBruteForceAttempts", totalAttempts);
            
            // 暴力破解评分
            int bruteForceScore = calculateBruteForceRiskScore(attacks);
            riskInfo.put("bruteForceRiskScore", bruteForceScore);
        }
        
        // 计算综合风险评分
        for (Map<String, Object> riskInfo : ipRiskMap.values()) {
            int totalScore = 0;
            
            if (riskInfo.containsKey("scanRiskScore")) {
                totalScore += (Integer) riskInfo.get("scanRiskScore");
            }
            
            if (riskInfo.containsKey("bruteForceRiskScore")) {
                totalScore += (Integer) riskInfo.get("bruteForceRiskScore");
            }
            
            // 如果同时有扫描和暴力破解行为，额外加分
            if (riskInfo.containsKey("scanRiskScore") && riskInfo.containsKey("bruteForceRiskScore")) {
                totalScore += 20; // 综合威胁加分
            }
            
            riskInfo.put("totalRiskScore", totalScore);
            riskInfo.put("riskLevel", getRiskLevel(totalScore));
        }
        
        // 按风险评分排序，返回高危IP
        return ipRiskMap.values().stream()
                .sorted((a, b) -> Integer.compare((Integer) b.get("totalRiskScore"), (Integer) a.get("totalRiskScore")))
                .collect(Collectors.toList());
    }
    
    /**
     * 计算扫描行为风险评分
     */
    private int calculateScanRiskScore(ScanAnalysisResult scan) {
        int score = 0;
        
        // 基于扫描目标IP数量评分
        if (scan.getUniqueDestIps() >= 100) score += 30;
        else if (scan.getUniqueDestIps() >= 50) score += 20;
        else if (scan.getUniqueDestIps() >= 20) score += 10;
        else if (scan.getUniqueDestIps() >= 10) score += 5;
        
        // 基于扫描端口数量评分
        if (scan.getUniqueDestPorts() >= 50) score += 25;
        else if (scan.getUniqueDestPorts() >= 20) score += 15;
        else if (scan.getUniqueDestPorts() >= 10) score += 10;
        else if (scan.getUniqueDestPorts() >= 5) score += 5;
        
        // 基于连接总数评分
        if (scan.getTotalConnections() >= 1000) score += 25;
        else if (scan.getTotalConnections() >= 500) score += 15;
        else if (scan.getTotalConnections() >= 100) score += 10;
        else if (scan.getTotalConnections() >= 50) score += 5;
        
        return score;
    }
    
    /**
     * 计算暴力破解风险评分
     */
    private int calculateBruteForceRiskScore(List<BruteForceAnalysisResult> attacks) {
        int score = 0;
        
        long totalAttempts = attacks.stream()
                .mapToLong(BruteForceAnalysisResult::getAttemptCount)
                .sum();
        
        // 基于总尝试次数评分
        if (totalAttempts >= 1000) score += 40;
        else if (totalAttempts >= 500) score += 30;
        else if (totalAttempts >= 100) score += 20;
        else if (totalAttempts >= 50) score += 10;
        else if (totalAttempts >= 20) score += 5;
        
        // 基于攻击目标数量评分
        if (attacks.size() >= 20) score += 20;
        else if (attacks.size() >= 10) score += 15;
        else if (attacks.size() >= 5) score += 10;
        else if (attacks.size() >= 2) score += 5;
        
        return score;
    }
    
    /**
     * 根据评分确定风险等级
     */
    private String getRiskLevel(int score) {
        if (score >= 80) return "极高";
        else if (score >= 60) return "高";
        else if (score >= 40) return "中";
        else if (score >= 20) return "低";
        else return "较低";
    }
}