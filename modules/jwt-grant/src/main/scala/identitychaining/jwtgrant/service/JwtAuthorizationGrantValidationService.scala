package identitychaining.jwtgrant.service

import cats.data.EitherT
import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import java.time.Instant

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.TimeClaimsError
import identitychaining.core.service.JwtService
import identitychaining.core.service.ports.{KeyResolutionService, ReplayProtectionService}
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.{
  JwtAuthorizationGrantClaims,
  JwtAuthorizationGrantError,
  TrustedDomain,
  ValidatedJwtAuthorizationGrant
}
import identitychaining.jwtgrant.service.ports.TrustedDomainRepository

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

  private type Result[A] = EitherT[F, JwtAuthorizationGrantError, A]

  def validate(assertion: Assertion): F[Either[JwtAuthorizationGrantError, ValidatedJwtAuthorizationGrant]] = {
    val checks: Result[ValidatedJwtAuthorizationGrant] = for {
      now      <- EitherT.liftF(Clock[F].realTimeInstant)
      (jwt, c) <- EitherT.fromEither[F](
        JwtService.parse(assertion.value, config.maxAssertionBytes).leftMap(JwtAuthorizationGrantError.Malformed(_))
      )
      iss = Option(c.getIssuer).getOrElse("")
      domain <- EitherT.fromOptionF(
        IssuerId.option(iss).flatTraverse(domains.forIssuer),
        JwtAuthorizationGrantError.UntrustedIssuer(iss)
      )
      _ <- EitherT.cond[F](
        domain.expectedType.accepts(jwt.getHeader),
        (),
        JwtAuthorizationGrantError.WrongType(Option(jwt.getHeader.getType).map(_.getType))
      )
      _ <- EitherT.cond[F](
        config.allowedAlgorithms.contains(jwt.getHeader.getAlgorithm),
        (),
        JwtAuthorizationGrantError.DisallowedAlgorithm(jwt.getHeader.getAlgorithm.getName)
      )
      _      <- verifySignature(jwt, domain)
      claims <- EitherT.fromEither[F](checkClaims(domain, c, now))
      _      <- claims.jwtId.traverse_ { jti =>
        EitherT(replay.firstUse(domain.id, jti, acceptedUntil(claims.expiresAt), now).map { fresh =>
          Either.cond(fresh, (), JwtAuthorizationGrantError.Replayed)
        })
      }
    } yield ValidatedJwtAuthorizationGrant(domain, claims)
    checks.value
  }

  /** If no key matches, A's AS may have rotated its keys: refresh once and try again. */
  private def verifySignature(jwt: SignedJWT, domain: TrustedDomain): Result[Unit] =
    EitherT(keys.keysFor(domain.keys)).leftMap(JwtAuthorizationGrantError.KeysUnavailable(_)).flatMap { set =>
      JwtService.verify(jwt, set) match {
        case Some(ok) => EitherT.cond[F](ok, (), JwtAuthorizationGrantError.BadSignature)
        case None     =>
          EitherT(keys.refresh(domain.keys)).leftMap(JwtAuthorizationGrantError.KeysUnavailable(_)).flatMap { fresh =>
            EitherT.fromEither[F](JwtService.verify(jwt, fresh) match {
              case Some(true)  => Right(())
              case Some(false) => Left(JwtAuthorizationGrantError.BadSignature)
              case None        => Left(JwtAuthorizationGrantError.NoMatchingKey)
            })
          }
      }
    }

  /** When a grant stops being accepted. The replay check must remember it for exactly as long. */
  private def acceptedUntil(exp: Instant): Instant = exp.plusMillis(config.clockSkew.toMillis)

  private def checkClaims(
      domain: TrustedDomain,
      c: JWTClaimsSet,
      now: Instant
  ): Either[JwtAuthorizationGrantError, JwtAuthorizationGrantClaims] = {
    def invalid(reason: String) = JwtAuthorizationGrantError.InvalidClaims(reason)
    for {
      sub <- Subject.either(Option(c.getSubject).getOrElse("")).leftMap(_ => invalid("sub is missing"))
      aud = JwtService.audiences(c)
      _     <- Either.cond(aud.nonEmpty, (), invalid("aud is missing"))
      _     <- Either.cond(aud.exists(acceptsAudience), (), invalid("aud does not name this authorization server"))
      _     <- Either.cond(!config.requireSingleAudience || aud.sizeIs == 1, (), invalid("aud must be a single value"))
      times <- JwtService.checkTimes(c, now, config.clockSkew).leftMap {
        case TimeClaimsError.Expired => JwtAuthorizationGrantError.Expired
        case other                   => invalid(other.message)
      }
      exp = times.expiresAt
      iat = times.issuedAt
      _ <- Either.cond(iat.isDefined || !config.requireIssuedAt, (), invalid("iat is missing"))
      _ <- Either.cond(iat.forall(exp.isAfter), (), invalid("exp is not after iat"))
      _ <- Either.cond(
        !exp.isAfter(iat.getOrElse(now).plusMillis(config.maxGrantLifetime.toMillis)),
        (),
        invalid(s"grant lifetime exceeds ${config.maxGrantLifetime}")
      )
      jti <- Option(c.getJWTID).filter(_.nonEmpty) match {
        case Some(j)                     => Right(Some(JwtId.assume(j)))
        case None if config.requireJwtId => Left(invalid("jti is missing"))
        case None                        => Right(None)
      }
      scopeStr <- JwtService.stringClaim(c, "scope").leftMap(invalid)
      scope    <- scopeStr.traverse(Scope.parse).leftMap(e => invalid(s"scope: $e"))
      clientId <- JwtService.stringClaim(c, "client_id").leftMap(invalid)
    } yield JwtAuthorizationGrantClaims(
      domain.issuer,
      sub,
      aud,
      exp,
      iat,
      jti,
      scope,
      clientId,
      JwtService.extraClaims(c)
    )
  }

  private def acceptsAudience(aud: String): Boolean =
    aud == config.issuer || (config.acceptTokenEndpointAsAudience && aud == config.tokenEndpoint)
}
