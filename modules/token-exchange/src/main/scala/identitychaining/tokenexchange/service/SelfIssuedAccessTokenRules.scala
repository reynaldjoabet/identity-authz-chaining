package identitychaining.tokenexchange.service

import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import java.time.Instant

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.ExpectedJwtType
import identitychaining.core.service.JwtService
import identitychaining.core.syntax.*
import identitychaining.tokenexchange.config.SelfIssuedAccessTokenConfig
import identitychaining.tokenexchange.domain.{SubjectTokenError, ValidatedSubjectToken}

/** The checks on an access token this AS issued itself, before and after its signature is verified. */
private[identitychaining] final class SelfIssuedAccessTokenRules(config: SelfIssuedAccessTokenConfig) {
  import SelfIssuedAccessTokenRules.*
  import SubjectTokenError.Invalid

  def beforeSignature(
      token: SubjectToken,
      tokenType: TokenTypeId
  ): Either[SubjectTokenError, (jwt: SignedJWT, claims: JWTClaimsSet)] =
    for {
      _        <- Either.cond(SupportedTypes.contains(tokenType), (), SubjectTokenError.UnsupportedType(tokenType))
      (jwt, c) <- JwtService.parse(token.value, config.maxTokenBytes).left.map(Invalid(_))
      _        <- Either.cond(accessTokenType.accepts(jwt.getHeader), (), Invalid("typ must be at+jwt"))
      _        <- Either.cond(
        config.allowedAlgorithms.contains(jwt.getHeader.getAlgorithm),
        (),
        Invalid(s"algorithm ${jwt.getHeader.getAlgorithm} not accepted")
      )
      _ <- Either.cond(
        Option(c.getIssuer).contains(config.issuer),
        (),
        Invalid("not issued by this authorization server")
      )
    } yield (jwt = jwt, claims = c)

  /** @param result
    *   what verifying the signature gave, or why the keys could not be fetched
    */
  def checkSignature(result: Either[String, Option[Boolean]]): Either[SubjectTokenError, Unit] =
    result.left
      .map(SubjectTokenError.KeysUnavailable(_))
      .flatMap(verified => Either.cond(verified.contains(true), (), Invalid("signature does not verify")))

  def checkClaims(
      c: JWTClaimsSet,
      client: Option[ClientId],
      now: Instant
  ): Either[SubjectTokenError, ValidatedSubjectToken] =
    for {
      sub         <- Subject.either(Option(c.getSubject).getOrElse("")).left.map(_ => Invalid("sub is missing"))
      times       <- JwtService.checkTimes(c, now, config.clockSkew).left.map(e => Invalid(e.message))
      tokenClient <- JwtService.stringClaim(c, "client_id").left.map(Invalid(_))
      _           <- Either.cond(
        !config.requireSameClient || (tokenClient.isDefined && tokenClient == client.map(c => c: String)),
        (),
        SubjectTokenError.NotForThisClient
      )
      scopeStr <- JwtService.stringClaim(c, "scope").left.map(Invalid(_))
      scope    <- scopeStr.traverseEither(Scope.parse).left.map(e => Invalid(s"scope: $e"))
    } yield ValidatedSubjectToken(sub, scope, Some(times.expiresAt), JwtService.extraClaims(c))
}

private[identitychaining] object SelfIssuedAccessTokenRules {

  val SupportedTypes: Set[TokenTypeId] = Set(TokenTypeId.AccessToken, TokenTypeId.Jwt)

  private val accessTokenType = ExpectedJwtType.Explicit("at+jwt")
}
