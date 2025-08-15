package com.study.boot.security;

import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

@EnableWebSecurity
@Configuration
@Slf4j
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http, ApplicationContext applicationContext) throws Exception {
        http
                .formLogin(Customizer.withDefaults())
                .exceptionHandling(exceptionHandlingConfigurer ->
                        exceptionHandlingConfigurer
                                // 커스텀하게 사용할 AuthenticationEntryPoint 를 설정
                                .authenticationEntryPoint(
                                        // AuthenticationEntryPoint 람다식
                                        (request, response, authException) ->
                                                log.debug("AuthenticationException: {}", authException.getMessage())
                                )
                                // 커스텀하게 사용할 AccessDeniedHandler 를 설정
                                .accessDeniedHandler(
                                        (request, response, accessDeniedException) ->
                                                log.debug("AccessDeniedException: {}", accessDeniedException.getMessage())
                                )
                );

        return http.build();
    }

}
