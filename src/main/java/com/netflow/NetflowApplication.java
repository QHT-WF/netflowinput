package com.netflow;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Netflow数据分析系统主应用类
 * 
 * @author Netflow Team
 */
@SpringBootApplication
public class NetflowApplication {

    public static void main(String[] args) {
        SpringApplication.run(NetflowApplication.class, args);
    }
}