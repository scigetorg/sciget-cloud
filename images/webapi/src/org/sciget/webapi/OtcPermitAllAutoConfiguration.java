package org.sciget.webapi;

import org.ohdsi.webapi.security.authc.HttpSecurityShared;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Workaround for upstream OHDSI WebAPI 3.0.2 JwtAuthConfig omitting
 * /user/login/otc from its permitAll() matcher when
 * security.allowAnonymousAccess=false.
 *
 * <p>Permits ONLY /user/login/otc so ATLAS 3 can redeem single-use OIDC
 * one-time codes while all other endpoints remain fail-closed (401 without a
 * valid JWT).
 */
@AutoConfiguration
public class OtcPermitAllAutoConfiguration {

  @Bean
  @Order(10)
  public SecurityFilterChain otcAuthChain(
      HttpSecurity http, HttpSecurityShared httpSecurityShared) throws Exception {
    httpSecurityShared.configureDefaults(http);
    http
        .securityMatcher("/user/login/otc")
        .authorizeHttpRequests(auth -> auth
            .requestMatchers(req -> "GET".equals(req.getMethod())).permitAll()
            .anyRequest().denyAll());
    return http.build();
  }
}
