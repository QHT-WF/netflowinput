package com.netflow.dao;

import com.netflow.entity.NetflowData;
import com.netflow.dto.ScanAnalysisResult;
import com.netflow.dto.BruteForceAnalysisResult;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.BeanPropertyRowMapper;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * Netflow数据访问对象
 * 
 * @author Netflow Team
 */
@Repository
public class NetflowDao {
    
    @Autowired
    private JdbcTemplate jdbcTemplate;
    
    /**
     * 批量插入Netflow数据
     */
    public int batchInsert(List<NetflowData> dataList) {
        String sql = "INSERT INTO netflow_data " +
                "(source_ip, dest_ip, source_port, dest_port, start_time, protocol, " +
                "bytes_sent, packets_sent, duration, is_corrected, " +
                "original_source_ip, original_dest_ip, original_source_port, original_dest_port) " +
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        
        int totalInserted = 0;
        
        // 分批次插入，避免单次插入过多数据
        int batchSize = 1000;
        for (int i = 0; i < dataList.size(); i += batchSize) {
            int endIndex = Math.min(i + batchSize, dataList.size());
            List<NetflowData> batch = dataList.subList(i, endIndex);
            
            List<Object[]> batchArgs = batch.stream()
                    .map(data -> new Object[]{
                            data.getSourceIp(),
                            data.getDestIp(),
                            data.getSourcePort(),
                            data.getDestPort(),
                            data.getStartTime(),
                            data.getProtocol(),
                            data.getBytesSent(),
                            data.getPacketsSent(),
                            data.getDuration(),
                            data.getIsCorrected(),
                            data.getOriginalSourceIp(),
                            data.getOriginalDestIp(),
                            data.getOriginalSourcePort(),
                            data.getOriginalDestPort()
                    })
                    .collect(java.util.stream.Collectors.toList());
            
            int[] results = jdbcTemplate.batchUpdate(sql, batchArgs);
            totalInserted += java.util.Arrays.stream(results).sum();
        }
        
        return totalInserted;
    }
    
    /**
     * 查询扫描行为
     * 识别条件：短时间内连接多个不同IP或端口的行为
     */
    public List<ScanAnalysisResult> findScanBehavior(LocalDateTime startTime, LocalDateTime endTime, 
                                                    int minTargetIps, int minTargetPorts) {
        String sql = "SELECT " +
                "source_ip, " +
                "toDate(start_time) as scan_date, " +
                "uniq(dest_ip) as unique_dest_ips, " +
                "uniq(dest_port) as unique_dest_ports, " +
                "count() as total_connections, " +
                "min(start_time) as first_scan_time, " +
                "max(start_time) as last_scan_time " +
                "FROM netflow_data " +
                "WHERE start_time >= ? AND start_time <= ? " +
                "GROUP BY source_ip, toDate(start_time) " +
                "HAVING unique_dest_ips >= ? OR unique_dest_ports >= ? " +
                "ORDER BY total_connections DESC";
        
        return jdbcTemplate.query(sql, 
                new BeanPropertyRowMapper<>(ScanAnalysisResult.class),
                startTime, endTime, minTargetIps, minTargetPorts);
    }
    
    /**
     * 查询暴力破解行为
     * 识别条件：对特定IP的特定端口进行大量连接尝试
     */
    public List<BruteForceAnalysisResult> findBruteForceAttacks(LocalDateTime startTime, LocalDateTime endTime, 
                                                              int minAttempts) {
        String sql = "SELECT " +
                "source_ip, " +
                "dest_ip, " +
                "dest_port, " +
                "toDate(start_time) as attack_date, " +
                "count() as attempt_count, " +
                "min(start_time) as first_attempt_time, " +
                "max(start_time) as last_attempt_time " +
                "FROM netflow_data " +
                "WHERE start_time >= ? AND start_time <= ? " +
                "AND dest_port IN (22, 3389, 21, 23, 80, 443, 993, 995, 110, 143, 1433, 3306, 5432) " +
                "GROUP BY source_ip, dest_ip, dest_port, toDate(start_time) " +
                "HAVING attempt_count >= ? " +
                "ORDER BY attempt_count DESC";
        
        return jdbcTemplate.query(sql, 
                new BeanPropertyRowMapper<>(BruteForceAnalysisResult.class),
                startTime, endTime, minAttempts);
    }
    
    /**
     * 获取指定IP攻击的目标详情
     */
    public List<Map<String, Object>> getBruteForceTargets(String sourceIp, LocalDateTime startTime, LocalDateTime endTime) {
        String sql = "SELECT " +
                "dest_ip, " +
                "dest_port, " +
                "count() as attempt_count " +
                "FROM netflow_data " +
                "WHERE source_ip = ? " +
                "AND start_time >= ? AND start_time <= ? " +
                "AND dest_port IN (22, 3389, 21, 23, 80, 443, 993, 995, 110, 143, 1433, 3306, 5432) " +
                "GROUP BY dest_ip, dest_port " +
                "ORDER BY attempt_count DESC";
        
        return jdbcTemplate.queryForList(sql, sourceIp, startTime, endTime);
    }
    
    /**
     * 获取扫描IP的目标详情
     */
    public List<Map<String, Object>> getScanTargets(String sourceIp, LocalDateTime startTime, LocalDateTime endTime) {
        String sql = "SELECT " +
                "arrayDistinct(groupArray(dest_ip)) as target_ips, " +
                "arrayDistinct(groupArray(dest_port)) as target_ports " +
                "FROM netflow_data " +
                "WHERE source_ip = ? " +
                "AND start_time >= ? AND start_time <= ? " +
                "GROUP BY source_ip";
        
        return jdbcTemplate.queryForList(sql, sourceIp, startTime, endTime);
    }
    
    /**
     * 统计数据总数
     */
    public long countTotal() {
        return jdbcTemplate.queryForObject("SELECT count() FROM netflow_data", Long.class);
    }
    
    /**
     * 统计纠正数据数量
     */
    public long countCorrected() {
        return jdbcTemplate.queryForObject("SELECT count() FROM netflow_data WHERE is_corrected = 1", Long.class);
    }
}