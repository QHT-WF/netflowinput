package com.netflow;

import com.netflow.entity.NetflowData;
import com.netflow.service.DataCorrectionService;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 数据纠正服务测试
 * 
 * @author Netflow Team
 */
@SpringBootTest
public class DataCorrectionServiceTest {
    
    private DataCorrectionService dataCorrectionService = new DataCorrectionService();
    
    @Test
    public void testCorrectData_ShouldSwapWhenServerPortOnSource() {
        // 测试场景：源端口是服务端口，目的端口是临时端口，应该交换
        NetflowData data = NetflowData.builder()
                .sourceIp("192.168.1.100")
                .destIp("10.0.0.50")
                .sourcePort(22)  // SSH服务端口
                .destPort(54321) // 临时端口
                .startTime(LocalDateTime.now())
                .protocol("TCP")
                .isCorrected(0)
                .build();
        
        NetflowData corrected = dataCorrectionService.correctData(data);
        
        // 验证数据被纠正
        assertEquals(1, corrected.getIsCorrected());
        assertEquals("10.0.0.50", corrected.getSourceIp());
        assertEquals("192.168.1.100", corrected.getDestIp());
        assertEquals(54321, corrected.getSourcePort());
        assertEquals(22, corrected.getDestPort());
        
        // 验证原始数据被保存
        assertEquals("192.168.1.100", corrected.getOriginalSourceIp());
        assertEquals("10.0.0.50", corrected.getOriginalDestIp());
        assertEquals(22, corrected.getOriginalSourcePort());
        assertEquals(54321, corrected.getOriginalDestPort());
    }
    
    @Test
    public void testCorrectData_ShouldNotSwapWhenDirectionCorrect() {
        // 测试场景：客户端(临时端口) -> 服务端(服务端口)，方向正确，不应交换
        NetflowData data = NetflowData.builder()
                .sourceIp("192.168.1.100")
                .destIp("192.168.1.200")
                .sourcePort(54321) // 临时端口
                .destPort(80)      // HTTP服务端口
                .startTime(LocalDateTime.now())
                .protocol("TCP")
                .isCorrected(0)
                .build();
        
        NetflowData corrected = dataCorrectionService.correctData(data);
        
        // 验证数据未被纠正
        assertEquals(0, corrected.getIsCorrected());
        assertEquals("192.168.1.100", corrected.getSourceIp());
        assertEquals("192.168.1.200", corrected.getDestIp());
        assertEquals(54321, corrected.getSourcePort());
        assertEquals(80, corrected.getDestPort());
    }
    
    @Test
    public void testCorrectData_HttpsTraffic() {
        // 测试HTTPS流量场景
        NetflowData data = NetflowData.builder()
                .sourceIp("10.0.0.100")
                .destIp("8.8.8.8")
                .sourcePort(45678)
                .destPort(443)
                .startTime(LocalDateTime.now())
                .protocol("TCP")
                .isCorrected(0)
                .build();
        
        NetflowData corrected = dataCorrectionService.correctData(data);
        
        // 验证HTTPS访问方向正确，不需要纠正
        assertEquals(0, corrected.getIsCorrected());
        assertEquals(443, corrected.getDestPort());
    }
}