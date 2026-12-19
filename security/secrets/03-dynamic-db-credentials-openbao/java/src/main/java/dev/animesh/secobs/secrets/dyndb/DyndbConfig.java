/*
 * Wiring: the OpenBao client, the keeper (renewed by a scheduler, revoked on shutdown), and the DataSource.
 * Author: Animesh Kumar Dubey
 */
package dev.animesh.secobs.secrets.dyndb;

import javax.sql.DataSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;

@Configuration
public class DyndbConfig {

    @Bean
    OpenBaoClient openBaoClient(DyndbProperties p) {
        return new OpenBaoClient(p.baoAddr(), p.baoToken(), System::currentTimeMillis);
    }

    @Bean(destroyMethod = "revoke")
    LeaseKeeper leaseKeeper(OpenBaoClient bao, DyndbProperties p) {
        return new LeaseKeeper(bao, p.role(), p.leaseIncrement(), System::currentTimeMillis);
    }

    @Bean
    DataSource dataSource(LeaseKeeper keeper, DyndbProperties p) {
        return new RotatingDataSource(keeper, p.jdbcUrl());
    }

    @Bean
    JdbcTemplate jdbcTemplate(DataSource ds) {
        return new JdbcTemplate(ds);
    }

    @Bean
    KeeperTicker keeperTicker(LeaseKeeper keeper) {
        return new KeeperTicker(keeper);
    }

    static class KeeperTicker {
        private final LeaseKeeper keeper;

        KeeperTicker(LeaseKeeper keeper) {
            this.keeper = keeper;
        }

        @Scheduled(fixedDelayString = "${orders.tick-millis:500}")
        void tick() {
            keeper.tick();
        }
    }
}
