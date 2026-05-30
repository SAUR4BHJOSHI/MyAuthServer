package com.captain.myauthserver.config;


import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.UUID;

@Configuration
public class AppAuthConfig {

    // Code_Verifier    = CEAGUEI2UBp4b6lokdy0lKawJ2exKGbKh7r-KyptBd_MUNL2
    // Code Challenge   = VgTaOfsf_C7KJerfxnN8pPZgRijc_NuGVhuDZdU9qpY
    // http://localhost:8080/oauth2/authorize?response_type=code&client_id=client&redirect_uri=http://localhost:8082/redirect/&scope=openid&state=cUlEl1hH6nrwIgcB&code_challenge=VgTaOfsf_C7KJerfxnN8pPZgRijc_NuGVhuDZdU9qpY&code_challenge_method=S256

    @Bean
    @Order(1)
    public SecurityFilterChain asSecurityFilterChain(HttpSecurity http) throws Exception {

        OAuth2AuthorizationServerConfigurer oAuth2Configurer =
                new OAuth2AuthorizationServerConfigurer();


        http.securityMatcher(oAuth2Configurer.getEndpointsMatcher())
                .with(oAuth2Configurer, (authServer) ->
                    authServer.oidc(Customizer.withDefaults()))
                .authorizeHttpRequests(req ->
                        req.anyRequest().authenticated());

        http.exceptionHandling(e ->
                e.authenticationEntryPoint(
                new LoginUrlAuthenticationEntryPoint("/login")
        ));


        return http.build();
    }


    @Bean
    @Order(2)
    public  SecurityFilterChain appSecurityFilterChain(HttpSecurity http) throws Exception {

        http.authorizeHttpRequests(req -> req.anyRequest().authenticated())
                .formLogin(Customizer.withDefaults());

        return http.build();
    }


    @Bean
    public RegisteredClientRepository registeredClientRepository() {
        RegisteredClient oidcClient = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("client")
                .clientSecret("secret")
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://localhost:8082/redirect/")
                .scope(OidcScopes.OPENID)
                .build();


        return new InMemoryRegisteredClientRepository(oidcClient);
    }

    @Bean
    public JWKSource<SecurityContext>  jwkSource() throws Exception {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        KeyPair keyPair = keyPairGenerator.generateKeyPair();

        RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
        RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();

        RSAKey rsaKey = new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID(UUID.randomUUID().toString())
                .build();

        JWKSet jwkSet = new JWKSet(rsaKey);

        return new ImmutableJWKSet<>(jwkSet);

    }

    @Bean
    public AuthorizationServerSettings  authorizationServerSettings() {
        return AuthorizationServerSettings.builder()
                .build();
    }




}
