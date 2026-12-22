package identitychaining.jwtgrant.service

import cats.data.EitherT
import cats.effect.{Clock, Sync}
import cats.syntax.all.*

import identitychaining.core.domain.*
import identitychaining.core.service.{KeyResolutionService, ReplayProtectionService, SignatureVerificationService}
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.{JwtAuthorizationGrantError, ValidatedJwtAuthorizationGrant}

/** Checks a JWT grant the way RFC 7523 section 3 says, as RFC 10092 section 2.4.2 requires.
  *
  * `iss` selects the trusted domain before anything else, and only that domain's keys are used. `aud` must name this
  * AS. `exp` is required, and with the default config `iat` and `jti` too; the `jti` is then accepted once.
  */
final class JwtAuthorizationGrantValidationService[F[_]: Sync](
    config: JwtAuthorizationGrantConfig,
    domains: TrustedDomainRepository[F],
    keys: KeyResolutionService[F],
    replay: ReplayProtectionService[F]
) {

  private val rules = JwtAuthorizationGrantRules(config)

  def validate(assertion: Assertion): F[Either[JwtAuthorizationGrantError, ValidatedJwtAuthorizationGrant]] =
    (for {
      (jwt, c, issuer) <- EitherT.fromEither[F](rules.read(assertion))
      domain           <- EitherT(domains.forIssuer(issuer).map(rules.checkIssuerAndHeader(issuer, _, jwt)))
      _                <- EitherT(SignatureVerificationService.verify(keys, domain.keys, jwt).map(rules.checkSignature))
      now              <- EitherT.liftF(Clock[F].realTimeInstant)
      claims           <- EitherT.fromEither[F](rules.checkClaims(domain, c, now))
      _                <- claims.jwtId.traverse_ { jti =>
        EitherT(
          replay
            .firstUse(domain.id, jti, rules.acceptedUntil(claims), now)
            .map(Either.cond(_, (), JwtAuthorizationGrantError.Replayed))
        )
      }
    } yield ValidatedJwtAuthorizationGrant(domain, claims)).value
}
