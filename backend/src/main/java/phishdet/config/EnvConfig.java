package phishdet.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** The process environment as a bean, for the API and the migrate job alike; tests replace it with their own map. */
@Configuration
public class EnvConfig {

    @Bean
    Env env() {
        return Env.system();
    }
}
