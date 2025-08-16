package com.study.boot.security;

import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.core.GrantedAuthorityDefaults;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

@EnableWebSecurity
@Configuration
@Slf4j
public class SecurityConfig {

    private static final String AUTHORITY_PREFIX = "APP_ROLE_";

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                .formLogin(Customizer.withDefaults())
                .authorizeHttpRequests(authorize ->
                        authorize
                                .requestMatchers("/css/**").permitAll()
                                .requestMatchers("/images/**").permitAll()
                                .requestMatchers("/webjars/**").permitAll()
                                .requestMatchers("/favicon.*", "/*/icon-*").permitAll()

                                .requestMatchers("user").hasRole("USER")
                                .requestMatchers("db").hasRole("DB")
                                .requestMatchers("admin").hasRole("ADMIN")

                                .anyRequest().authenticated()
                );

        return http.build();
    }

    @Bean
    public GrantedAuthorityDefaults grantedAuthorityDefaults() {
        return new GrantedAuthorityDefaults(AUTHORITY_PREFIX);
    }

    @Bean
    public UserDetailsService userDetailsService() {
        // 스프링에서 제공해주는 User를 사용하는 경우
        // UserBuilder의 roles 메서드 내부에서는 prefix가 ROLE_ 로 하드코딩되어있어서 authorities 메서드를 사용해야함
        UserDetails user = User.withUsername("user")
                .password("{noop}1111")
                .authorities(AUTHORITY_PREFIX + "USER")
                .build();
        UserDetails db = User.withUsername("db")
                .password("{noop}1111")
                .roles(AUTHORITY_PREFIX + "DB")
                .build();
        UserDetails admin = User.withUsername("admin")
                .password("{noop}1111")
                .roles(AUTHORITY_PREFIX + "ADMIN")
                .build();
        return new InMemoryUserDetailsManager(user, db, admin);
    }

}