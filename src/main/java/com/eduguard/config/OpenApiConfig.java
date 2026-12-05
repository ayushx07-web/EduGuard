package com.eduguard.config;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Configures the OpenAPI (Swagger) documentation page.
 * After starting the app, visit /swagger-ui.html to see all endpoints.
 * Login uses a session cookie that Swagger and Postman keep automatically.
 */
@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI eduGuardOpenAPI() {
        return new OpenAPI()
                .info(new Info()
                        .title("EduGuard API")
                        .description("A simple secure backend for an education app. "
                                + "Students and teachers register and log in. Every login attempt "
                                + "is recorded and analyzed for suspicious behavior. "
                                + "Login uses a session cookie — after calling /api/auth/login, "
                                + "Swagger and Postman keep the cookie automatically.")
                        .version("1.0.0"));
    }
}
