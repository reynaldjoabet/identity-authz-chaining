package identitychaining.tokenexchange.service

import cats.data.EitherT
import cats.effect.Sync
import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

import identitychaining.clientauth.service.{ClientAuthenticationService, TokenRequestRules}
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, TokenRequestForm}
import identitychaining.core.domain.tokenexchange.{ExchangeTarget, TokenExchangeResponse}
import identitychaining.core.service.GrantTypeService
import identitychaining.tokenexchange.config.TokenExchangeConfig
import identitychaining.tokenexchange.domain.TargetDomain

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
final class TokenExchangeService[F[_]: Sync](
    config: TokenExchangeConfig,
    clients: ClientAuthenticationService[F],
    targets: TargetDomainRepository[F],
    subjectTokens: SubjectTokenValidationService[F],
    transcription: ClaimsTranscriptionService[F],
    grants: JwtAuthorizationGrantIssuanceService[F]
) extends GrantTypeService[F] {

  type Response = TokenExchangeResponse

  private type Result[A] = EitherT[F, OAuthError, A]

  private val rules = TokenExchangeRules(config)

  val grantType: GrantType = GrantType.TokenExchange

  val responseCodec: JsonValueCodec[TokenExchangeResponse] = TokenExchangeResponse.codec

  def handle(
      basic: Option[BasicCredentials],
      form: TokenRequestForm
  ): F[Either[OAuthError, TokenExchangeResponse]] = {
    val flow: Result[TokenExchangeResponse] = for {
      _      <- EitherT.fromEither[F](TokenRequestRules.checkGrantType(grantType, form))
      client <- EitherT(clients.authenticate(basic, form))
      _      <- EitherT.fromEither[F](
        TokenRequestRules.requireClient(client, config.requireClientAuthentication, basic)
      )
      request  <- EitherT.fromEither[F](rules.readRequest(form))
      target   <- targetDomain(request.target)
      clientId <- EitherT.fromEither[F](rules.clientId(client, form))
      _        <- EitherT.fromEither[F](rules.checkMayChain(target, clientId))
      subject  <- EitherT(subjectTokens.validate(request.subjectToken, request.subjectTokenType, clientId))
        .leftMap(rules.subjectTokenRefused)
      scope   <- EitherT.fromEither[F](rules.limitScope(subject, target, request.scope))
      content <- EitherT(transcription.transcribe(subject, client, target, scope)).leftMap(rules.transcriptionRefused)
      _       <- EitherT.fromEither[F](rules.checkTranscribed(content, scope))
      grant   <- EitherT.liftF(grants.issue(content, target, clientId, subject.expiresAt))
    } yield rules.response(grant, content, request)
    flow.value
  }

  private def targetDomain(target: ExchangeTarget): Result[TargetDomain] =
    EitherT {
      (target.resource.flatTraverse(targets.forResource), target.audience.flatTraverse(targets.forAudience))
        .mapN(rules.targetDomain(target, _, _))
    }
}
