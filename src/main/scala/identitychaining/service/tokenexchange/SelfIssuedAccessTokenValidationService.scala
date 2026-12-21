package identitychaining.service.tokenexchange

import cats.data.EitherT
import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import java.time.Instant
import scala.concurrent.duration.*
import scala.jdk.CollectionConverters.*

import identitychaining.model.*
import identitychaining.model.jwt.ExpectedJwtType
import identitychaining.model.keys.KeySource
import identitychaining.model.tokenexchange.{SubjectTokenError, ValidatedSubjectToken}
import identitychaining.service.jwt.JoseService
import identitychaining.service.keys.KeyResolutionService

/** Accepts JWT access tokens (RFC 9068) that this AS issued, as the `subject_token` of an exchange.
  *
  * Checks the signature with this AS's own keys, `typ` `at+jwt`, `iss`, `exp`, `iat` and `nbf`, and, unless
  * `requireSameClient` is off, that the token's `client_id` is the requesting client (RFC 10092 section 5.3), so a
  * token stolen from one client cannot be exchanged by another.
  *
  * Every claim but the registered ones is offered to claims transcription, which forwards none unless configured.
  *
  * @param keys
  *   this AS's own verification keys
  */
final class SelfIssuedAccessTokenValidationService[F[_]: Sync](
    issuer: IssuerId,
    keys: KeySource,
    resolver: KeyResolutionService[F],
    requireSameClient: Boolean = true,
    clockSkew: NonNegativeDuration = NonNegativeDuration(30, SECONDS),
    allowedAlgorithms: AllowedAlgorithms = AllowedAlgorithms.all,
    maxTokenBytes: ByteLimit = ByteLimit(16384)
) extends SubjectTokenValidationService[F] {

  private type Result[A] = EitherT[F, SubjectTokenError, A]

  private val accessTokenType = ExpectedJwtType.Explicit("at+jwt")

  val supportedTypes: Set[TokenTypeId] = Set(TokenTypeId.AccessToken, TokenTypeId.Jwt)

  def validate(
      token: SubjectToken,
      tokenType: TokenTypeId,
      client: Option[ClientId]
  ): F[Either[SubjectTokenError, ValidatedSubjectToken]] = {
    def invalid(reason: String)               = SubjectTokenError.Invalid(reason)
    val checks: Result[ValidatedSubjectToken] = for {
      _        <- EitherT.cond[F](supportedTypes.contains(tokenType), (), SubjectTokenError.UnsupportedType(tokenType))
      now      <- EitherT.liftF(Clock[F].realTimeInstant)
      (jwt, c) <- EitherT.fromEither[F](JoseService.parse(token.value, maxTokenBytes).leftMap(invalid))
      _        <- EitherT.cond[F](accessTokenType.accepts(jwt.getHeader), (), invalid("typ must be at+jwt"))
      _        <- EitherT.cond[F](
        allowedAlgorithms.contains(jwt.getHeader.getAlgorithm),
        (),
        invalid(s"algorithm ${jwt.getHeader.getAlgorithm} not accepted")
      )
      _ <- EitherT.cond[F](Option(c.getIssuer).contains(issuer), (), invalid("not issued by this authorization server"))
      _ <- verify(jwt)
      subject <- EitherT.fromEither[F](checkClaims(c, client, now))
    } yield subject
    checks.value
  }

  private def verify(jwt: SignedJWT): Result[Unit] = {
    val bad = SubjectTokenError.Invalid("signature does not verify")
    EitherT(resolver.keysFor(keys)).leftMap(SubjectTokenError.KeysUnavailable(_)).flatMap { set =>
      JoseService.verify(jwt, set) match {
        case Some(ok) => EitherT.cond[F](ok, (), bad)
        case None     =>
          EitherT(resolver.refresh(keys)).leftMap(SubjectTokenError.KeysUnavailable(_)).flatMap { fresh =>
            EitherT.cond[F](JoseService.verify(jwt, fresh).contains(true), (), bad)
          }
      }
    }
  }

  private def checkClaims(
      c: JWTClaimsSet,
      client: Option[ClientId],
      now: Instant
  ): Either[SubjectTokenError, ValidatedSubjectToken] = {
    def invalid(reason: String) = SubjectTokenError.Invalid(reason)
    val skew                    = clockSkew.toMillis
    for {
      sub <- Subject.either(Option(c.getSubject).getOrElse("")).leftMap(_ => invalid("sub is missing"))
      exp <- Option(c.getExpirationTime).map(_.toInstant).toRight(invalid("exp is missing"))
      _   <- Either.cond(now.isBefore(exp.plusMillis(skew)), (), invalid("expired"))
      _   <- Either.cond(
        Option(c.getIssueTime).forall(!_.toInstant.isAfter(now.plusMillis(skew))),
        (),
        invalid("iat is in the future")
      )
      _ <- Either.cond(
        Option(c.getNotBeforeTime).forall(!_.toInstant.isAfter(now.plusMillis(skew))),
        (),
        invalid("nbf is in the future")
      )
      tokenClient <- JoseService.stringClaim(c, "client_id").leftMap(invalid)
      _           <- Either.cond(
        !requireSameClient || (tokenClient.isDefined && tokenClient == client.map(c => c: String)),
        (),
        SubjectTokenError.NotForThisClient
      )
      scopeStr <- JoseService.stringClaim(c, "scope").leftMap(invalid)
      scope    <- scopeStr.traverse(Scope.parse).leftMap(e => invalid(s"scope: $e"))
    } yield ValidatedSubjectToken(sub, scope, Some(exp), extraClaims(c))
  }

  private def extraClaims(c: JWTClaimsSet): Map[ExtraClaimName, AnyRef] =
    c.getClaims.asScala.toMap.flatMap { case (name, value) =>
      ExtraClaimName.option(name).flatMap(n => Option(value).map(n -> _))
    }
}
