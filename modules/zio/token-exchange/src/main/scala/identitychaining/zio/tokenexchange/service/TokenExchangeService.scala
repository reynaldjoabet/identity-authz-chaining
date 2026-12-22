package identitychaining.zio.tokenexchange.service

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import zio.{IO, URLayer, ZIO, ZLayer}

import identitychaining.clientauth.service.TokenRequestRules
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, TokenRequestForm}
import identitychaining.core.domain.tokenexchange.{ExchangeTarget, TokenExchangeResponse}
import identitychaining.tokenexchange.config.TokenExchangeConfig
import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.TokenExchangeRules
import identitychaining.zio.clientauth.service.ClientAuthenticationService
import identitychaining.zio.core.service.GrantTypeService

/** The token endpoint of the AS of domain A for identity chaining (RFC 10092 section 2.3): a token exchange (RFC 8693)
  * whose result is a JWT grant for the AS of domain B.
  *
  * In order, it checks:
  *   1. the client (section 5.1), required unless the config allows public clients;
  *   1. the request: `subject_token` and its type, `requested_token_type` (only a JWT can be issued), no `actor_token`;
  *   1. the target: `resource` or `audience` names one target domain this client may chain to;
  *   1. the `subject_token`, and that this client may use it (section 5.3);
  *   1. the scope: no wider than the `subject_token`'s or the target's (section 2.5);
  *   1. claims transcription, then signs the grant.
  */
final class TokenExchangeService(
    config: TokenExchangeConfig,
    clients: ClientAuthenticationService,
    targets: TargetDomainRepository,
    subjectTokens: SubjectTokenValidationService,
    transcription: ClaimsTranscriptionService,
    grants: JwtAuthorizationGrantIssuanceService
) extends GrantTypeService {

  type Response = TokenExchangeResponse

  private val rules = TokenExchangeRules(config)

  val grantType: GrantType = GrantType.TokenExchange

  val responseCodec: JsonValueCodec[TokenExchangeResponse] = TokenExchangeResponse.codec

  def handle(basic: Option[BasicCredentials], form: TokenRequestForm): IO[OAuthError, TokenExchangeResponse] =
    for {
      _        <- ZIO.fromEither(TokenRequestRules.checkGrantType(grantType, form))
      client   <- clients.authenticate(basic, form)
      _        <- ZIO.fromEither(TokenRequestRules.requireClient(client, config.requireClientAuthentication, basic))
      request  <- ZIO.fromEither(rules.readRequest(form))
      target   <- targetDomain(request.target)
      clientId <- ZIO.fromEither(rules.clientId(client, form))
      _        <- ZIO.fromEither(rules.checkMayChain(target, clientId))
      subject  <- subjectTokens
        .validate(request.subjectToken, request.subjectTokenType, clientId)
        .mapError(rules.subjectTokenRefused)
      scope   <- ZIO.fromEither(rules.limitScope(subject, target, request.scope))
      content <- transcription.transcribe(subject, client, target, scope).mapError(rules.transcriptionRefused)
      _       <- ZIO.fromEither(rules.checkTranscribed(content, scope))
      grant   <- grants.issue(content, target, clientId, subject.expiresAt)
    } yield rules.response(grant, content, request)

  private def targetDomain(target: ExchangeTarget): IO[OAuthError, TargetDomain] =
    ZIO
      .foreach(target.resource)(targets.forResource)
      .zipWith(ZIO.foreach(target.audience)(targets.forAudience)) { (byResource, byAudience) =>
        rules.targetDomain(target, byResource.flatten, byAudience.flatten)
      }
      .absolve
}

object TokenExchangeService {

  val layer: URLayer[
    TokenExchangeConfig & ClientAuthenticationService & TargetDomainRepository & SubjectTokenValidationService &
      ClaimsTranscriptionService & JwtAuthorizationGrantIssuanceService,
    TokenExchangeService
  ] = ZLayer.derive[TokenExchangeService]
}
