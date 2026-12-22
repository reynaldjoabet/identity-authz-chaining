package identitychaining.authorizationserver.wiring

import com.nimbusds.jose.jwk.JWKSet
import zio.http.Routes
import zio.ZIO

import identitychaining.authorizationserver.config.{
  AppConfig,
  DeploymentRules,
  InvalidConfiguration,
  Registrations,
  ServerSettings
}
import identitychaining.clientauth.config.ClientAuthenticationConfig
import identitychaining.clientauth.persistence.InMemoryClientRepository
import identitychaining.clientauth.service.{ClientAuthenticationService, RegisteredClientAuthenticationService}
import identitychaining.core.domain.*
import identitychaining.core.domain.keys.KeySource
import identitychaining.core.inmemory.InMemoryReplayProtectionService
import identitychaining.core.service.{
  GrantTypeService,
  KeyResolutionService,
  MetadataService,
  ReplayProtectionService,
  TokenRequestLimiter
}
import identitychaining.http.client.{HttpKeyResolutionService, ZioHttpCommonHttpClient}
import identitychaining.http.server.{
  AuthorizationServerRoutes,
  HealthRoutes,
  LogContext,
  Readiness,
  RequestIdMiddleware
}
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.persistence.InMemoryTrustedDomainRepository
import identitychaining.jwtgrant.service.{
  AccessTokenService,
  AuthorizationPolicyService,
  JwtAccessTokenIssuanceService,
  JwtAuthorizationGrantValidationService,
  SubjectTranscriptionService
}
import identitychaining.tokenexchange.config.{SelfIssuedAccessTokenConfig, TokenExchangeConfig}
import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.persistence.InMemoryTargetDomainRepository
import identitychaining.tokenexchange.service.{
  ClaimsTranscriptionService,
  JwtAuthorizationGrantIssuanceService,
  SelfIssuedAccessTokenValidationService,
  TokenExchangeService
}

/** Wires the authorization server: the only place that picks adapters for the ports. The choices are those of the cats
  * app:
  *
  *   - clients and other domains: in memory, from the registrations file
  *   - keys of clients (`private_key_jwt`) and of trusted domains: from the file, or fetched over HTTPS
  *   - replay protection of client assertions and grants: in memory, so one instance; see `modules/redis/README.md`
  *   - token exchange (if there are target domains): subject tokens are access tokens this AS issued itself, checked
  *     with its own signing key
  *   - JWT grant (if there are trusted domains): subjects namespaced by domain, the default domain limits on scopes and
  *     resources
  *   - every response has an `X-Request-Id`, which is also on the lines logged for the request
  *   - at most `maxTokenRequests` token requests at a time; one more gets 503 and `Retry-After` at once
  *   - told to stop, it answers `/health/ready` with 503 for `shutdownDrain` before it stops listening
  *
  * It uses constructors rather than layers, because which services exist depends on the registrations.
  */
object Application {

  /** Serves until interrupted. Fails with `InvalidConfiguration` before it listens if the configuration cannot be used.
    */
  def server(config: AppConfig): ZIO[Any, Throwable, Nothing] = {
    val s = config.server
    (for {
      _         <- ZIO.foreachDiscard(DeploymentRules.warnings(s.environment, s.outgoingAddresses))(ZIO.logWarning(_))
      keys      <- ZIO.service[KeyResolutionService]
      replay    <- ZIO.service[ReplayProtectionService]
      limiter   <- TokenRequestLimiter.make(s.maxTokenRequests)
      routes    <- ZIO.fromEither(routes(config, keys, replay, limiter)).mapError(InvalidConfiguration(_))
      readiness <- Readiness.make
      drain = (ZIO.logInfo("Stopping: not ready for new requests, still listening") @@
        LogContext.kv("drain" -> s.shutdownDrain)) *> readiness.drain(s.shutdownDrain)
      app = (routes ++ HealthRoutes.routes(readiness)) @@ RequestIdMiddleware
      never <- HttpServer.serve(s.host, s.port, app, beforeStop = drain) { port =>
        ZIO.logInfo("authorization-server listening") @@ LogContext.kv("host" -> s.host, "port" -> port)
      }
    } yield never).provide(
      ZioHttpCommonHttpClient.live(s.outgoingAddresses),
      HttpKeyResolutionService.layer(),
      InMemoryReplayProtectionService.layer
    )
  }

  /** The token endpoint for the grants the registrations turn on, the metadata and the JWK Set, or why the
    * configuration cannot be used.
    */
  def routes(
      config: AppConfig,
      keys: KeyResolutionService,
      replay: ReplayProtectionService,
      limiter: TokenRequestLimiter
  ): Either[String, Routes[Any, Nothing]] = {
    val s         = config.server
    val r         = config.registrations
    val publicSet = JWKSet(s.signingKey.publicJwk)
    for {
      _          <- DeploymentRules.check(s.environment, s.signingKey, r)
      repository <- InMemoryClientRepository(r.clients)
      clients = RegisteredClientAuthenticationService(
        ClientAuthenticationConfig(s.issuer, s.tokenEndpoint),
        repository,
        keys,
        replay
      )
      exchange <- served(r.targetDomains)(tokenExchange(s, _, clients, keys, publicSet))
      grant    <- served(r.trustedDomains)(jwtGrant(s, _, clients, keys, replay))
      handlers = (exchange ++ grant).map(limiter.limited)
      _ <- Either.cond(handlers.nonEmpty, (), Registrations.NoGrantToServe)
      metadata = MetadataService.authorizationServerMetadata(
        s.issuer,
        s.tokenEndpoint,
        handlers.map(_.grantType),
        clients.methods,
        Some(s.jwksUri)
      )
      routes <- AuthorizationServerRoutes(handlers, metadata, Some(publicSet))
    } yield routes
  }

  /** The handler of a grant, if any domain turns it on. */
  private def served[A](domains: List[A])(
      handler: List[A] => Either[String, GrantTypeService]
  ): Either[String, List[GrantTypeService]] =
    if (domains.isEmpty) Right(Nil) else handler(domains).map(List(_))

  private def tokenExchange(
      s: ServerSettings,
      targets: List[TargetDomain],
      clients: ClientAuthenticationService,
      keys: KeyResolutionService,
      publicSet: JWKSet
  ): Either[String, GrantTypeService] =
    for {
      repository <- InMemoryTargetDomainRepository(targets)
      ownKeys    <- VerificationKeys.either(publicSet)
      config = TokenExchangeConfig(s.issuer, s.tokenEndpoint)
    } yield TokenExchangeService(
      config,
      clients,
      repository,
      SelfIssuedAccessTokenValidationService(SelfIssuedAccessTokenConfig(s.issuer, KeySource.Static(ownKeys)), keys),
      ClaimsTranscriptionService.forwardConfigured,
      JwtAuthorizationGrantIssuanceService(config, s.signingKey)
    )

  private def jwtGrant(
      s: ServerSettings,
      trusted: List[TrustedDomain],
      clients: ClientAuthenticationService,
      keys: KeyResolutionService,
      replay: ReplayProtectionService
  ): Either[String, GrantTypeService] =
    InMemoryTrustedDomainRepository(trusted).map { repository =>
      val config = JwtAuthorizationGrantConfig(s.issuer, s.tokenEndpoint)
      AccessTokenService(
        config,
        clients,
        JwtAuthorizationGrantValidationService(config, repository, keys, replay),
        SubjectTranscriptionService.namespaced,
        AuthorizationPolicyService.domainLimits,
        JwtAccessTokenIssuanceService(config, s.signingKey)
      )
    }
}
