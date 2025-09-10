package com.netflow.service;

import com.netflow.entity.NetflowData;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.regex.Pattern;

/**
 * 数据纠正服务
 * 负责识别和纠正源/目的IP和端口的方向性
 * 
 * @author Netflow Team
 */
@Slf4j
@Service
public class DataCorrectionService {
    
    // 常见服务端口列表
    private static final Set<Integer> SERVER_PORTS = new HashSet<>(Arrays.asList(
            // Web服务
            80, 443, 8080, 8443, 9080, 9443,
            // 远程访问
            22, 23, 3389, 5900,
            // 邮件服务
            25, 110, 143, 993, 995, 587,
            // 数据库
            1433, 3306, 5432, 1521, 27017,
            // FTP
            21, 990,
            // DNS
            53,
            // 其他常见服务
            135, 139, 445, 993, 995, 1080, 1433, 1521, 2049, 2375, 3306, 5432,
            6379, 11211, 27017, 50070
    ));
    
    // 内网IP地址段
    private static final List<String> PRIVATE_IP_RANGES = Arrays.asList(
            "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.",
            "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
            "172.29.", "172.30.", "172.31.", "192.168."
    );
    
    // 客户端临时端口范围
    private static final int EPHEMERAL_PORT_START = 32768;
    private static final int EPHEMERAL_PORT_END = 65535;
    
    /**
     * 纠正Netflow数据的源和目的
     */
    public NetflowData correctData(NetflowData data) {
        if (data == null) {
            return data;
        }
        
        // 保存原始数据
        String originalSourceIp = data.getSourceIp();
        String originalDestIp = data.getDestIp();
        Integer originalSourcePort = data.getSourcePort();
        Integer originalDestPort = data.getDestPort();
        
        boolean needCorrection = false;
        
        // 执行纠正逻辑
        if (shouldSwapDirection(data)) {
            // 交换源和目的
            data.setSourceIp(originalDestIp);
            data.setDestIp(originalSourceIp);
            data.setSourcePort(originalDestPort);
            data.setDestPort(originalSourcePort);
            needCorrection = true;
            
            log.debug("数据方向已纠正: {}:{} -> {}:{} 变为 {}:{} -> {}:{}",
                    originalSourceIp, originalSourcePort, originalDestIp, originalDestPort,
                    data.getSourceIp(), data.getSourcePort(), data.getDestIp(), data.getDestPort());
        }
        
        if (needCorrection) {
            data.setIsCorrected(1);
            data.setOriginalSourceIp(originalSourceIp);
            data.setOriginalDestIp(originalDestIp);
            data.setOriginalSourcePort(originalSourcePort);
            data.setOriginalDestPort(originalDestPort);
        }
        
        return data;
    }
    
    /**
     * 判断是否需要交换源和目的
     * 纠正原则：
     * 1. 服务端口应该在目的端
     * 2. 内网IP更可能是客户端
     * 3. 临时端口更可能是客户端
     */
    private boolean shouldSwapDirection(NetflowData data) {
        int score = 0;
        
        // 规则1: 端口判断（权重最高）
        boolean sourceIsServerPort = SERVER_PORTS.contains(data.getSourcePort());
        boolean destIsServerPort = SERVER_PORTS.contains(data.getDestPort());
        
        if (sourceIsServerPort && !destIsServerPort) {
            score += 10; // 源端口是服务端口，目的端口不是，可能需要交换
        } else if (!sourceIsServerPort && destIsServerPort) {
            score -= 10; // 目的端口是服务端口，源端口不是，方向正确
        }
        
        // 规则2: 临时端口判断
        boolean sourceIsEphemeral = isEphemeralPort(data.getSourcePort());
        boolean destIsEphemeral = isEphemeralPort(data.getDestPort());
        
        if (!sourceIsEphemeral && destIsEphemeral) {
            score += 5; // 源端口不是临时端口，目的端口是，可能需要交换
        } else if (sourceIsEphemeral && !destIsEphemeral) {
            score -= 5; // 源端口是临时端口，目的端口不是，方向正确
        }
        
        // 规则3: IP地址类型判断
        boolean sourceIsPrivate = isPrivateIp(data.getSourceIp());
        boolean destIsPrivate = isPrivateIp(data.getDestIp());
        
        if (sourceIsPrivate && !destIsPrivate) {
            score += 3; // 源IP是内网，目的IP是外网，内网更可能是客户端
        } else if (!sourceIsPrivate && destIsPrivate) {
            score -= 3; // 源IP是外网，目的IP是内网，可能是外部访问内网服务
        }
        
        // 规则4: 特殊端口组合判断
        if (isOutboundConnection(data.getSourcePort(), data.getDestPort())) {
            score -= 8; // 明确的出站连接模式
        } else if (isInboundConnection(data.getSourcePort(), data.getDestPort())) {
            score += 8; // 明确的入站连接模式
        }
        
        // 规则5: 端口号大小比较（辅助判断）
        if (data.getSourcePort() < data.getDestPort() && SERVER_PORTS.contains(data.getSourcePort())) {
            score += 2; // 小端口号在源端且是服务端口
        } else if (data.getDestPort() < data.getSourcePort() && SERVER_PORTS.contains(data.getDestPort())) {
            score -= 2; // 小端口号在目的端且是服务端口
        }
        
        log.debug("方向判断得分: {} ({}:{} -> {}:{})", 
                score, data.getSourceIp(), data.getSourcePort(), data.getDestIp(), data.getDestPort());
        
        return score > 0;
    }
    
    /**
     * 判断是否为临时端口
     */
    private boolean isEphemeralPort(int port) {
        return port >= EPHEMERAL_PORT_START && port <= EPHEMERAL_PORT_END;
    }
    
    /**
     * 判断是否为内网IP
     */
    private boolean isPrivateIp(String ip) {
        if (ip == null) return false;
        
        for (String range : PRIVATE_IP_RANGES) {
            if (ip.startsWith(range)) {
                return true;
            }
        }
        
        // 检查127.x.x.x本地回环
        if (ip.startsWith("127.")) {
            return true;
        }
        
        // 检查169.254.x.x链路本地地址
        if (ip.startsWith("169.254.")) {
            return true;
        }
        
        return false;
    }
    
    /**
     * 识别出站连接模式
     * 客户端（高端口）-> 服务端（低端口）
     */
    private boolean isOutboundConnection(int sourcePort, int destPort) {
        return isEphemeralPort(sourcePort) && 
               SERVER_PORTS.contains(destPort) && 
               sourcePort > destPort;
    }
    
    /**
     * 识别入站连接模式  
     * 服务端（低端口）<- 客户端（高端口）
     * 这种情况下数据方向可能需要纠正
     */
    private boolean isInboundConnection(int sourcePort, int destPort) {
        return SERVER_PORTS.contains(sourcePort) && 
               isEphemeralPort(destPort) && 
               sourcePort < destPort;
    }
    
    /**
     * 批量纠正数据
     */
    public List<NetflowData> correctDataBatch(List<NetflowData> dataList) {
        if (dataList == null || dataList.isEmpty()) {
            return dataList;
        }
        
        List<NetflowData> correctedList = new ArrayList<>();
        int correctedCount = 0;
        
        for (NetflowData data : dataList) {
            NetflowData corrected = correctData(data);
            correctedList.add(corrected);
            
            if (corrected.getIsCorrected() == 1) {
                correctedCount++;
            }
        }
        
        log.info("批量纠正完成，总数: {}, 纠正数: {}", dataList.size(), correctedCount);
        
        return correctedList;
    }
    
    /**
     * 获取纠正统计信息
     */
    public Map<String, Object> getCorrectionStats(List<NetflowData> dataList) {
        Map<String, Object> stats = new HashMap<>();
        
        if (dataList == null || dataList.isEmpty()) {
            stats.put("total", 0);
            stats.put("corrected", 0);
            stats.put("correctionRate", 0.0);
            return stats;
        }
        
        long correctedCount = dataList.stream()
                .mapToInt(data -> data.getIsCorrected() == 1 ? 1 : 0)
                .sum();
        
        double correctionRate = (double) correctedCount / dataList.size() * 100;
        
        stats.put("total", dataList.size());
        stats.put("corrected", correctedCount);
        stats.put("correctionRate", Math.round(correctionRate * 100.0) / 100.0);
        
        return stats;
    }
}