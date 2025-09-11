package com.netflow.service;

import com.netflow.entity.NetflowData;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.*;

/**
 * 数据纠正服务
 * 基于多维度评分算法自动纠正Netflow数据的源目地址方向
 */
@Slf4j
@Service
public class DataCorrectionService {
    
    // 服务端口集合
    private static final Set<Integer> SERVER_PORTS = new HashSet<Integer>() {{
        add(21); add(22); add(23); add(25); add(53); add(80); add(110); add(143);
        add(443); add(993); add(995); add(1433); add(3306); add(3389); add(5432);
        add(6379); add(8080); add(8443); add(9200);
    }};
    
    // 内网IP地址段
    private static final String[] PRIVATE_IP_RANGES = {
        "10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.",
        "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.",
        "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168."
    };
    
    // 临时端口范围
    private static final int EPHEMERAL_PORT_START = 32768;
    private static final int EPHEMERAL_PORT_END = 65535;
    
    /**
     * 纠正单条数据
     */
    public NetflowData correctData(NetflowData data) {
        if (data == null) {
            return null;
        }
        
        // 如果已经纠正过，直接返回
        if (data.getIs_corrected() != null && data.getIs_corrected() == 1) {
            return data;
        }
        
        // 保存原始数据
        String originalSrcIp = data.getIP_SRC_ADDR();
        String originalDstIp = data.getIP_DST_ADDR();
        Integer originalSrcPort = data.getL4_SRC_PORT();
        Integer originalDstPort = data.getL4_DST_PORT();
        
        // 判断是否需要纠正
        boolean b = shouldSwapDirection(data);
        if (b) {
            // 交换源目地址和端口
            data.setIP_SRC_ADDR(originalDstIp);
            data.setIP_DST_ADDR(originalSrcIp);
            data.setL4_SRC_PORT(originalDstPort);
            data.setL4_DST_PORT(originalSrcPort);
            
            // 交换流量统计
            Long tempBytes = data.getIN_BYTES();
            data.setIN_BYTES(data.getOUT_BYTES());
            data.setOUT_BYTES(tempBytes);
            
            Integer tempPkts = data.getIN_PKTS();
            data.setIN_PKTS(data.getOUT_PKTS());
            data.setOUT_PKTS(tempPkts);
            
            // 标记为已纠正
            data.setIs_corrected(1);
            data.setOriginal_src_ip(originalSrcIp);
            data.setOriginal_dst_ip(originalDstIp);
            data.setOriginal_src_port(originalSrcPort);
            data.setOriginal_dst_port(originalDstPort);
            
            log.debug("数据纠正: {}:{} -> {}:{} 改为 {}:{} -> {}:{}", 
                    originalSrcIp, originalSrcPort, originalDstIp, originalDstPort,
                    data.getIP_SRC_ADDR(), data.getL4_SRC_PORT(), data.getIP_DST_ADDR(), data.getL4_DST_PORT());
        } else {
            // 标记为未纠正
            data.setIs_corrected(0);
        }
        
        return data;
    }
    
    /**
     * 批量纠正数据
     */
    public void correctDataBatch(List<NetflowData> dataList) {
        if (dataList == null || dataList.isEmpty()) {
            return;
        }
        
        int correctedCount = 0;
        for (NetflowData data : dataList) {
            // 逐一遍历，纠正单条
            NetflowData correctedData = correctData(data);
            if (correctedData != null && correctedData.getIs_corrected() != null && correctedData.getIs_corrected() == 1) {
                correctedCount++;
            }
        }
        
        log.info("批量数据纠正完成，总计 {} 条，纠正 {} 条", dataList.size(), correctedCount);
    }
    
    /**
     * 判断是否需要交换源目方向
     */
    private boolean shouldSwapDirection(NetflowData data) {
        double score = 0.0;
        
        // 维度1: 端口类型评分 (权重30%)
        if (data.getL4_SRC_PORT() != null && data.getL4_DST_PORT() != null) {
            if (SERVER_PORTS.contains(data.getL4_SRC_PORT()) && isEphemeralPort(data.getL4_DST_PORT())) {
                // 源端口是服务端口，目的端口是临时端口，可能需要纠正
                score += 0.3;
            }
        }
        
        // 维度2: IP类型评分 (权重25%)
        if (data.getIP_SRC_ADDR() != null && data.getIP_DST_ADDR() != null) {
            // 源是否是内网
            boolean srcIsPrivate = isPrivateIp(data.getIP_SRC_ADDR());
            // 目标是否是内网
            boolean dstIsPrivate = isPrivateIp(data.getIP_DST_ADDR());
            
            if (!srcIsPrivate && dstIsPrivate) {
                // 外网到内网，可能需要纠正
                score += 0.25;
            }
        }
        
        // 维度3: 流量模式评分 (权重25%)
        if (data.getIN_BYTES() != null && data.getOUT_BYTES() != null) {
            if (data.getIN_BYTES() > 0 && data.getOUT_BYTES() > 0) {
                if (data.getIN_BYTES() < data.getOUT_BYTES()) {
                    // 出流量大于入流量，可能是服务端响应
                    score += 0.25;
                }
            }
        }
        
        // 维度4: 协议特征评分 (权重20%)
        if (data.getL4_DST_PORT() != null) {
            if (SERVER_PORTS.contains(data.getL4_DST_PORT())) {
                // 目的端口是服务端口，方向可能正确
                score -= 0.2;
            }
        }
        
        // 如果评分超过阈值，执行纠正
        return score > 0.5;
    }
    
    /**
     * 判断是否为内网IP
     */
    private boolean isPrivateIp(String ip) {
        if (ip == null) {
            return false;
        }
        for (String range : PRIVATE_IP_RANGES) {
            if (ip.startsWith(range)) {
                return true;
            }
        }
        return false;
    }
    
    /**
     * 判断是否为临时端口
     */
    private boolean isEphemeralPort(int port) {
        return port >= EPHEMERAL_PORT_START && port <= EPHEMERAL_PORT_END;
    }
}