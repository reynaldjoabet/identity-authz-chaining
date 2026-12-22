package identitychaining.zio.jwtgrant.service

import zio.{Clock, IO, URLayer, ZIO, ZLayer}

import identitychaining.core.domain.*
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.{JwtAuthorizationGrantError, ValidatedJwtAuthorizationGrant}
import identitychaining.jwtgrant.service.JwtAuthorizationGrantRules
import identitychaining.zio.core.service.{KeyResolutionService, ReplayProtectionService, SignatureVerificationService}

/** Checks a JWT grant the way RFC 7523 section 3 says, as RFC 10092 section 2.4.2 requires.
  *
  * `iss` selects the trusted domain before anything else, and only that domain's keys are used. `aud` must name this
  * AS. `exp` is required, and with the default config `iat` and `jti` too; the `jti` is then accepted once.
  */
final class JwtAuthorizationGrantValidationService(
    config: JwtAuthorizationGrantConfig,
    domains: TrustedDomainRepository,
    keys: KeyResolutionService,
    replay: ReplayProtectionService
) {

  private val rules = JwtAuthorizationGrantRules(config)

  def validate(assertion: Assertion): IO[JwtAuthorizationGrantError, ValidatedJwtAuthorizationGrant] =
    for {
      (jwt, c, issuer) <- ZIO.fromEither(rules.read(assertion))
      domain           <- domains.forIssuer(issuer).map(rules.checkIssuerAndHeader(issuer, _, jwt)).absolve
      _      <- SignatureVerificationService.verify(keys, domain.keys, jwt).either.map(rules.checkSignature).absolve
      now    <- Clock.instant
      claims <- ZIO.fromEither(rules.checkClaims(domain, c, now))
      _      <- ZIO.foreachDiscard(claims.jwtId) { jti =>
        ZIO
          .fail(JwtAuthorizationGrantError.Replayed)
          .unlessZIO(replay.firstUse(domain.id, jti, rules.acceptedUntil(claims), now))
      }
    } yield ValidatedJwtAuthorizationGrant(domain, claims)
}

object JwtAuthorizationGrantValidationService {

  val layer: URLayer[
    JwtAuthorizationGrantConfig & TrustedDomainRepository & KeyResolutionService & ReplayProtectionService,
    JwtAuthorizationGrantValidationService
  ] = ZLayer.derive[JwtAuthorizationGrantValidationService]
}
