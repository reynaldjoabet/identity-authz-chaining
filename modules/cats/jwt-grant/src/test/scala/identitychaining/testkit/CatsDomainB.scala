package identitychaining.testkit

import cats.effect.IO
import cats.syntax.all.*

import identitychaining.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}
import identitychaining.core.service.KeyResolutionService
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
import identitychaining.testkit.CatsClients.*
import identitychaining.testkit.DomainB.*
import identitychaining.testkit.TestValues.*

/** The AS of domain B, wired as in production, trusting domain A and with `client-a` registered. */
object CatsDomainB {

  def accessTokenService(
      config: JwtAuthorizationGrantConfig = jwtAuthorizationGrantConfig,
      domains: List[TrustedDomain] = List(trustedA),
      subjects: SubjectTranscriptionService[IO] = SubjectTranscriptionService.namespaced[IO],
      keys: KeyResolutionService[IO] = StaticKeyResolutionService[IO]()
  ): IO[AccessTokenService[IO]] =
    (clientsAt(bIssuer, bTokenEndpoint), InMemoryReplayProtectionService.make[IO]).mapN { (clients, replay) =>
      (
        AccessTokenService[IO](
          config,
          clients,
          JwtAuthorizationGrantValidationService[IO](
            config,
            valid(InMemoryTrustedDomainRepository[IO](domains)),
            keys,
            replay
          ),
          subjects,
          AuthorizationPolicyService.domainLimits[IO],
          JwtAccessTokenIssuanceService[IO](config, signingKey(bKey))
        )
      )
    }
}
