package identitychaining.jwtgrant.service

import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import java.time.Instant

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.TimeClaimsError
import identitychaining.core.service.JwtService
import identitychaining.core.syntax.*
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.{JwtAuthorizationGrantClaims, JwtAuthorizationGrantError, TrustedDomain}

/** The checks on a JWT grant (RFC 7523 section 3, as RFC 10092 section 2.4.2 requires), step by step. The
  * `JwtAuthorizationGrantValidationService` of each effect library calls the steps in the order they are written here,
  * and does the lookups in between.
  */
private[identitychaining] final class JwtAuthorizationGrantRules(config: JwtAuthorizationGrantConfig) {

  /** The grant, and the issuer it names: that alone selects the trusted domain, and with it the keys. */
  def read(
      assertion: Assertion
  ): Either[JwtAuthorizationGrantError, (jwt: SignedJWT, claims: JWTClaimsSet, issuer: IssuerId)] =
    for {
      (jwt, c) <- JwtService
        .parse(assertion.value, config.maxAssertionBytes)
        .left
        .map(JwtAuthorizationGrantError.Malformed(_))
      iss = Option(c.getIssuer).getOrElse("")
      issuer <- IssuerId.option(iss).toRight(JwtAuthorizationGrantError.UntrustedIssuer(iss))
    } yield (jwt = jwt, claims = c, issuer = issuer)

  /** @param domain
    *   the trusted domain with that issuer, if there is one
    */
  def checkIssuerAndHeader(
      issuer: IssuerId,
      domain: Option[TrustedDomain],
      jwt: SignedJWT
  ): Either[JwtAuthorizationGrantError, TrustedDomain] =
    for {
      trusted <- domain.toRight(JwtAuthorizationGrantError.UntrustedIssuer(issuer))
      _       <- Either.cond(
        trusted.expectedType.accepts(jwt.getHeader),
        (),
        JwtAuthorizationGrantError.WrongType(Option(jwt.getHeader.getType).map(_.getType))
      )
      _ <- Either.cond(
        config.allowedAlgorithms.contains(jwt.getHeader.getAlgorithm),
        (),
        JwtAuthorizationGrantError.DisallowedAlgorithm(jwt.getHeader.getAlgorithm.getName)
      )
    } yield trusted

  /** @param result
    *   what verifying the signature gave, or why the domain's keys could not be fetched
    */
  def checkSignature(result: Either[String, Option[Boolean]]): Either[JwtAuthorizationGrantError, Unit] =
    result match {
      case Right(Some(true))  => Right(())
      case Right(Some(false)) => Left(JwtAuthorizationGrantError.BadSignature)
      case Right(None)        => Left(JwtAuthorizationGrantError.NoMatchingKey)
      case Left(e)            => Left(JwtAuthorizationGrantError.KeysUnavailable(e))
    }

  def checkClaims(
      domain: TrustedDomain,
      c: JWTClaimsSet,
      now: Instant
  ): Either[JwtAuthorizationGrantError, JwtAuthorizationGrantClaims] = {
    def invalid(reason: String) = JwtAuthorizationGrantError.InvalidClaims(reason)
    for {
      sub <- Subject.either(Option(c.getSubject).getOrElse("")).left.map(_ => invalid("sub is missing"))
      aud = JwtService.audiences(c)
      _     <- Either.cond(aud.nonEmpty, (), invalid("aud is missing"))
      _     <- Either.cond(aud.exists(acceptsAudience), (), invalid("aud does not name this authorization server"))
      _     <- Either.cond(!config.requireSingleAudience || aud.sizeIs == 1, (), invalid("aud must be a single value"))
      times <- JwtService.checkTimes(c, now, config.clockSkew).left.map {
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
      scopeStr <- JwtService.stringClaim(c, "scope").left.map(invalid)
      scope    <- scopeStr.traverseEither(Scope.parse).left.map(e => invalid(s"scope: $e"))
      clientId <- JwtService.stringClaim(c, "client_id").left.map(invalid)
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

  /** When a grant stops being accepted. The replay check must remember it for exactly as long. */
  def acceptedUntil(claims: JwtAuthorizationGrantClaims): Instant =
    claims.expiresAt.plusMillis(config.clockSkew.toMillis)

  private def acceptsAudience(aud: String): Boolean =
    aud == config.issuer || (config.acceptTokenEndpointAsAudience && aud == config.tokenEndpoint)
}
