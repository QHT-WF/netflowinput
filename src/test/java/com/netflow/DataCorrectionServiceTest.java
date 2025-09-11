package com.netflow;

import com.netflow.util.DatabaseInitializer;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import javax.annotation.Resource;

/**
 * 数据纠正服务测试
 * 
 * @author Netflow Team
 */
@SpringBootTest
public class DataCorrectionServiceTest {

    @Resource
    private DatabaseInitializer databaseInitializer;

    @Test
    public void init(){
        databaseInitializer.rebuildNetflowTable();
    }

}