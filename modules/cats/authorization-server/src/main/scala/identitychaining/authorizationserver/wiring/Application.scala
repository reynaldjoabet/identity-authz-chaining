package identitychaining.authorizationserver.wiring

import cats.effect.{Async, LiftIO, Resource}
import cats.syntax.all.*
import com.nimbusds.jose.jwk.JWKSet
import fs2.io.net.Network
import org.http4s.HttpRoutes
import org.http4s.server.Server
import org.typelevel.log4cats.LoggerFactory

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
import identitychaining.http.client.HttpKeyResolutionService
import identitychaining.http.server.{AuthorizationServerRoutes, HealthRoutes, Readiness, RequestIdMiddleware}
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
import identitychaining.tokenexchange.config.TokenExchangeConfig
import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.persistence.InMemoryTargetDomainRepository
import identitychaining.tokenexchange.service.{
  ClaimsTranscriptionService,
  JwtAuthorizationGrantIssuanceService,
  SelfIssuedAccessTokenValidationService,
  TokenExchangeService
}

/** Wires the authorization server: the only place that picks adapters for the ports.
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
  */
object Application {

  def server[F[_]: {Async, LiftIO, Network, LoggerFactory}](config: AppConfig): Resource[F, Server] = {
    val s      = config.server
    val logger = LoggerFactory[F].getLoggerFromName("authorization-server")
    for {
      _ <- Resource.eval(DeploymentRules.warnings(s.environment, s.outgoingAddresses).traverse_(logger.warn(_)))
      requestIds <- Resource.eval(RequestIdMiddleware.make[F])
      keys       <- {
        given LoggerFactory[F] = requestIds.loggerFactory
        HttpKeyResolutionService.ember[F](s.outgoingAddresses)
      }
      replay  <- Resource.eval(InMemoryReplayProtectionService.make[F])
      limiter <- Resource.eval(TokenRequestLimiter.make[F](s.maxTokenRequests))
      routes  <- Resource.eval(
        Async[F].fromEither(routes[F](config, keys, replay, limiter).leftMap(InvalidConfiguration(_)))
      )
      readiness <- Resource.eval(Readiness.make[F])
      app = requestIds((routes <+> HealthRoutes[F](readiness)).orNotFound)
      server <- HttpServer.ember[F](s.host, s.port, app)
      // Released first, so while the server still listens.
      _ <- Resource.onFinalize(
        logger.info(s"Stopping: not ready for new requests, listening for another ${s.shutdownDrain}") *>
          readiness.drain(s.shutdownDrain)
      )
    } yield server
  }

  /** The token endpoint for the grants the registrations turn on, the metadata and the JWK Set, or why the
    * configuration cannot be used.
    */
  def routes[F[_]: Async](
      config: AppConfig,
      keys: KeyResolutionService[F],
      replay: ReplayProtectionService[F],
      limiter: TokenRequestLimiter[F]
  ): Either[String, HttpRoutes[F]] = {
    val s         = config.server
    val r         = config.registrations
    val publicSet = JWKSet(s.signingKey.publicJwk)
    for {
      _                <- DeploymentRules.check(s.environment, s.signingKey, r)
      clientRepository <- InMemoryClientRepository[F](r.clients)
      clients = RegisteredClientAuthenticationService[F](
        ClientAuthenticationConfig(s.issuer, s.tokenEndpoint),
        clientRepository,
        keys,
        replay
      )
      exchange <- r.targetDomains.toNel.traverse(ds => tokenExchange[F](s, ds.toList, clients, keys, publicSet))
      grant    <- r.trustedDomains.toNel.traverse(ds => jwtGrant[F](s, ds.toList, clients, keys, replay))
      handlers = (exchange.toList ++ grant.toList).map(limiter.limited)
      _ <- Either.cond(handlers.nonEmpty, (), Registrations.NoGrantToServe)
      metadata = MetadataService.authorizationServerMetadata(
        s.issuer,
        s.tokenEndpoint,
        handlers.map(_.grantType),
        clients.methods,
        Some(s.jwksUri)
      )
      routes <- AuthorizationServerRoutes[F](handlers, metadata, Some(publicSet))
    } yield routes
  }

  private def tokenExchange[F[_]: Async](
      s: ServerSettings,
      targets: List[TargetDomain],
      clients: ClientAuthenticationService[F],
      keys: KeyResolutionService[F],
      publicSet: JWKSet
  ): Either[String, GrantTypeService[F]] =
    for {
      repository <- InMemoryTargetDomainRepository[F](targets)
      ownKeys    <- VerificationKeys.either(publicSet)
      config = TokenExchangeConfig(s.issuer, s.tokenEndpoint)
    } yield TokenExchangeService[F](
      config,
      clients,
      repository,
      SelfIssuedAccessTokenValidationService[F](s.issuer, KeySource.Static(ownKeys), keys),
      ClaimsTranscriptionService.forwardConfigured[F],
      JwtAuthorizationGrantIssuanceService[F](config, s.signingKey)
    )

  private def jwtGrant[F[_]: Async](
      s: ServerSettings,
      trusted: List[TrustedDomain],
      clients: ClientAuthenticationService[F],
      keys: KeyResolutionService[F],
      replay: ReplayProtectionService[F]
  ): Either[String, GrantTypeService[F]] =
    InMemoryTrustedDomainRepository[F](trusted).map { repository =>
      val config = JwtAuthorizationGrantConfig(s.issuer, s.tokenEndpoint)
      AccessTokenService[F](
        config,
        clients,
        JwtAuthorizationGrantValidationService[F](config, repository, keys, replay),
        SubjectTranscriptionService.namespaced[F],
        AuthorizationPolicyService.domainLimits[F],
        JwtAccessTokenIssuanceService[F](config, s.signingKey)
      )
    }
}
