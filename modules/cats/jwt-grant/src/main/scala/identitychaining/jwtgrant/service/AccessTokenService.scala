package identitychaining.jwtgrant.service

import cats.data.EitherT
import cats.effect.Sync
import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

import identitychaining.clientauth.service.{ClientAuthenticationService, TokenRequestRules}
import identitychaining.core.domain.jwtgrant.{AccessTokenRequest, AccessTokenResponse}
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, TokenRequestForm}
import identitychaining.core.service.GrantTypeService
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig

/** The token endpoint of the AS of domain B for identity chaining (RFC 10092 section 2.4): a `jwt-bearer` request (RFC
  * 7523) that presents the JWT grant from domain A's AS.
  *
  * In order, it checks the client (section 5.5), the request, the grant (RFC 7523 section 3), the subject (it MUST be
  * identified here), and local policy, then issues an access token. There is no refresh token (section 5.4).
  */
final class AccessTokenService[F[_]: Sync](
    config: JwtAuthorizationGrantConfig,
    clients: ClientAuthenticationService[F],
    validator: JwtAuthorizationGrantValidationService[F],
    subjects: SubjectTranscriptionService[F],
    policy: AuthorizationPolicyService[F],
    tokens: AccessTokenIssuanceService[F]
) extends GrantTypeService[F] {

  type Response = AccessTokenResponse

  private type Result[A] = EitherT[F, OAuthError, A]

  private val rules = AccessTokenRules(config)

  val grantType: GrantType = GrantType.JwtBearer

  val responseCodec: JsonValueCodec[AccessTokenResponse] = AccessTokenResponse.codec

  def handle(
      basic: Option[BasicCredentials],
      form: TokenRequestForm
  ): F[Either[OAuthError, AccessTokenResponse]] = {
    val flow: Result[AccessTokenResponse] = for {
      _      <- EitherT.fromEither[F](TokenRequestRules.checkGrantType(grantType, form))
      client <- EitherT(clients.authenticate(basic, form))
      _      <- EitherT.fromEither[F](
        TokenRequestRules.requireClient(client, config.requireClientAuthentication, basic)
      )
      request <- EitherT.fromEither[F](AccessTokenRequest.from(form))
      // Before the grant is validated, which uses it up.
      resource <- EitherT.fromEither[F](rules.resource(request))
      grant    <- EitherT(validator.validate(request.jwtAuthorizationGrant)).leftMap(rules.grantRefused)
      subject  <- EitherT.fromOptionF(subjects.localSubject(grant), rules.unknownSubject)
      access   <- EitherT(policy.decide(grant, subject, request.scope, resource))
        .leftMap(rules.policyRefused(grant, _))
      token <- EitherT.liftF(tokens.issue(grant, access, client))
    } yield rules.response(token, access, request)
    flow.value
  }
}
