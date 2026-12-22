package identitychaining.zio.tokenexchange.service

import zio.{Clock, IO, URLayer, ZIO, ZLayer}

import identitychaining.core.domain.*
import identitychaining.tokenexchange.config.SelfIssuedAccessTokenConfig
import identitychaining.tokenexchange.domain.{SubjectTokenError, ValidatedSubjectToken}
import identitychaining.tokenexchange.service.SelfIssuedAccessTokenRules
import identitychaining.zio.core.service.{KeyResolutionService, SignatureVerificationService}

/** Accepts JWT access tokens (RFC 9068) that this AS issued, as the `subject_token` of an exchange.
  *
  * Checks the signature with this AS's own keys, `typ` `at+jwt`, `iss`, `exp`, `iat` and `nbf`, and, unless
  * `requireSameClient` is off, that the token's `client_id` is the requesting client (RFC 10092 section 5.3), so a
  * token stolen from one client cannot be exchanged by another.
  *
  * Every claim but the registered ones is offered to claims transcription, which forwards none unless configured.
  */
final class SelfIssuedAccessTokenValidationService(config: SelfIssuedAccessTokenConfig, resolver: KeyResolutionService)
    extends SubjectTokenValidationService {

  private val rules = SelfIssuedAccessTokenRules(config)

  val supportedTypes: Set[TokenTypeId] = SelfIssuedAccessTokenRules.SupportedTypes

  def validate(
      token: SubjectToken,
      tokenType: TokenTypeId,
      client: Option[ClientId]
  ): IO[SubjectTokenError, ValidatedSubjectToken] =
    for {
      (jwt, claims) <- ZIO.fromEither(rules.beforeSignature(token, tokenType))
      _   <- SignatureVerificationService.verify(resolver, config.keys, jwt).either.map(rules.checkSignature).absolve
      now <- Clock.instant
      subject <- ZIO.fromEither(rules.checkClaims(claims, client, now))
    } yield subject
}

object SelfIssuedAccessTokenValidationService {
  val layer: URLayer[SelfIssuedAccessTokenConfig & KeyResolutionService, SubjectTokenValidationService] =
    ZLayer.derive[SelfIssuedAccessTokenValidationService]
}
