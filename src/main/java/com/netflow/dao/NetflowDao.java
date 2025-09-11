package com.netflow.dao;

import com.netflow.entity.NetflowData;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;

import javax.annotation.Resource;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Netflow数据访问层
 */
@Repository
public class NetflowDao {
    
    @Resource
    private JdbcTemplate jdbcTemplate;
    
    /**
     * 批量插入Netflow数据
     */
    public int batchInsert(List<NetflowData> dataList) {
        if (dataList == null || dataList.isEmpty()) {
            return 0;
        }
        // 插入sql
        String sql = "INSERT INTO netflow_data (" +
                "IN_BYTES, IN_PKTS, OUT_BYTES, OUT_PKTS," +
                "IP_SRC_ADDR, IP_DST_ADDR, PROTOCOL," +
                "L4_SRC_PORT, L4_DST_PORT," +
                "TOS, DST_TOS, TCP_FLAGS," +
                "start_time, end_time," +
                "src_region, dst_region, src_group, dst_group," +
                "area, FLOW_SAMPLER_ID, user_scope," +
                "is_corrected, original_src_ip, original_dst_ip, original_src_port, original_dst_port" +
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

        List<Object[]> batchArgs = dataList.stream()
                .map(data -> new Object[]{
                        data.getIN_BYTES(),
                        data.getIN_PKTS(),
                        data.getOUT_BYTES(),
                        data.getOUT_PKTS(),
                        data.getIP_SRC_ADDR(),
                        data.getIP_DST_ADDR(),
                        data.getPROTOCOL(),
                        data.getL4_SRC_PORT(),
                        data.getL4_DST_PORT(),
                        data.getTOS(),
                        data.getDST_TOS(),
                        data.getTCP_FLAGS(),
                        // 特殊处理null
                        data.getStart_time() != null ? Timestamp.valueOf(data.getStart_time()) : null,
                        data.getEnd_time() != null ? Timestamp.valueOf(data.getEnd_time()) : null,
                        data.getSrc_region(),
                        data.getDst_region(),
                        data.getSrc_group(),
                        data.getDst_group(),
                        data.getArea(),
                        data.getFLOW_SAMPLER_ID(),
                        data.getUser_scope(),
                        data.getIs_corrected(),
                        data.getOriginal_src_ip(),
                        data.getOriginal_dst_ip(),
                        data.getOriginal_src_port(),
                        data.getOriginal_dst_port()
                })
                .collect(Collectors.toList());
        // 批量更新
        int[] results = jdbcTemplate.batchUpdate(sql, batchArgs);
        int successCount = 0;
        for (int result : results) {
            if (result > 0) successCount++;
        }
        
        return successCount;
    }
    
    
    /**
     * 查询最近的扫描行为IP
     * 一个源ip对应多个目标ip、端口
     */
    public List<String> findRecentScanIPs() {
//        String sql = "SELECT IP_SRC_ADDR " +
//                "FROM netflow_data " +
//                "WHERE start_time >= now() - INTERVAL 24 HOUR " +
//                "GROUP BY IP_SRC_ADDR " +
//                "HAVING uniq(IP_DST_ADDR) >= 10 OR uniq(L4_DST_PORT) >= 5 " +
//                "ORDER BY uniq(IP_DST_ADDR) DESC, uniq(L4_DST_PORT) DESC";
        String sql = "SELECT IP_SRC_ADDR " +
                "FROM netflow_db.netflow_data " +
                "GROUP BY IP_SRC_ADDR " +
                "HAVING uniq(IP_DST_ADDR) >= 10 OR uniq(L4_DST_PORT) >= 5 " +
                "ORDER BY uniq(IP_DST_ADDR) DESC, uniq(L4_DST_PORT) DESC";
        
        return jdbcTemplate.queryForList(sql, String.class);
    }
    
    
    /**
     * 查询最近的暴力破解IP
     * 目标端口是服务器常用端口、且同一源ip多次访问一个目标ip
     */
    public List<String> findRecentBruteForceIPs() {
        String sql = "SELECT IP_SRC_ADDR\n" +
                "FROM netflow_db.netflow_data \n" +
                "WHERE L4_DST_PORT IN (22, 3389, 21, 23, 80, 443, 993, 995, 110, 143, 1433, 3306, 5432)\n" +
                "GROUP BY IP_SRC_ADDR, IP_DST_ADDR, L4_DST_PORT \n" +
                "HAVING count() >= 20 \n" +
                "ORDER BY count() DESC";
        
        return jdbcTemplate.queryForList(sql, String.class);
    }
    
    
    /**
     * 获取最近暴力破解IP的目标详情
     * 自动查询所有暴力破解IP的攻击目标详情
     */
    public List<Map<String, Object>> getRecentBruteForceTargetDetails() {
        String sql = "SELECT \n" +
                "    IP_SRC_ADDR     as source_ip,\n" +
                "    IP_DST_ADDR     as target_ip,\n" +
                "    L4_DST_PORT     as target_port,\n" +
                "    count()         as attempt_count,\n" +
                "    min(start_time) as first_attempt,\n" +
                "    max(start_time) as last_attempt\n" +
                "FROM netflow_db.netflow_data \n" +
                "where IP_SRC_ADDR IN (SELECT \n" +
                "                          IP_SRC_ADDR \n" +
                "                      FROM netflow_db.netflow_data \n" +
                "                      WHERE  L4_DST_PORT IN (22, 3389, 21, 23, 80, 443, 993, 995, 110, 143, 1433, 3306, 5432) \n" +
                "                      GROUP BY IP_SRC_ADDR, IP_DST_ADDR, L4_DST_PORT  \n" +
                "                      HAVING count() >= 20 \n" +
                "                      )\n" +
                "GROUP BY IP_SRC_ADDR, IP_DST_ADDR, L4_DST_PORT\n" +
                "HAVING attempt_count >= 20\n" +
                "ORDER BY IP_SRC_ADDR, attempt_count\n" +
                "DESC;";
        
        return jdbcTemplate.queryForList(sql);
    }
    
    
    /**
     * 统计数据总数
     */
    public long countTotal() {
        return jdbcTemplate.queryForObject("SELECT count() FROM netflow_data", Long.class);
    }

}