package identitychaining.tokenexchange.service

import cats.data.EitherT
import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import scala.concurrent.duration.*

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.KeySource
import identitychaining.core.service.{KeyResolutionService, SignatureVerificationService}
import identitychaining.tokenexchange.config.SelfIssuedAccessTokenConfig
import identitychaining.tokenexchange.domain.{SubjectTokenError, ValidatedSubjectToken}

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

  private val rules = SelfIssuedAccessTokenRules(
    SelfIssuedAccessTokenConfig(issuer, keys, requireSameClient, clockSkew, allowedAlgorithms, maxTokenBytes)
  )

  val supportedTypes: Set[TokenTypeId] = SelfIssuedAccessTokenRules.SupportedTypes

  def validate(
      token: SubjectToken,
      tokenType: TokenTypeId,
      client: Option[ClientId]
  ): F[Either[SubjectTokenError, ValidatedSubjectToken]] =
    (for {
      (jwt, claims) <- EitherT.fromEither[F](rules.beforeSignature(token, tokenType))
      _             <- EitherT(SignatureVerificationService.verify(resolver, keys, jwt).map(rules.checkSignature))
      now           <- EitherT.liftF(Clock[F].realTimeInstant)
      subject       <- EitherT.fromEither[F](rules.checkClaims(claims, client, now))
    } yield subject).value
}
