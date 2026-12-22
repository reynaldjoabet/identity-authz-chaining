package identitychaining.zio.jwtgrant.service

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import zio.{IO, URLayer, ZIO, ZLayer}

import identitychaining.clientauth.service.TokenRequestRules
import identitychaining.core.domain.jwtgrant.{AccessTokenRequest, AccessTokenResponse}
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, TokenRequestForm}
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.service.AccessTokenRules
import identitychaining.zio.clientauth.service.ClientAuthenticationService
import identitychaining.zio.core.service.GrantTypeService

/** The token endpoint of the AS of domain B for identity chaining (RFC 10092 section 2.4): a `jwt-bearer` request (RFC
  * 7523) that presents the JWT grant from domain A's AS.
  *
  * In order, it checks the client (section 5.5), the request, the grant (RFC 7523 section 3), the subject (it MUST be
  * identified here), and local policy, then issues an access token. There is no refresh token (section 5.4).
  */
final class AccessTokenService(
    config: JwtAuthorizationGrantConfig,
    clients: ClientAuthenticationService,
    validator: JwtAuthorizationGrantValidationService,
    subjects: SubjectTranscriptionService,
    policy: AuthorizationPolicyService,
    tokens: AccessTokenIssuanceService
) extends GrantTypeService {

  type Response = AccessTokenResponse

  private val rules = AccessTokenRules(config)

  val grantType: GrantType = GrantType.JwtBearer

  val responseCodec: JsonValueCodec[AccessTokenResponse] = AccessTokenResponse.codec

  def handle(basic: Option[BasicCredentials], form: TokenRequestForm): IO[OAuthError, AccessTokenResponse] =
    for {
      _       <- ZIO.fromEither(TokenRequestRules.checkGrantType(grantType, form))
      client  <- clients.authenticate(basic, form)
      _       <- ZIO.fromEither(TokenRequestRules.requireClient(client, config.requireClientAuthentication, basic))
      request <- ZIO.fromEither(AccessTokenRequest.from(form))
      // Before the grant is validated, which uses it up.
      resource <- ZIO.fromEither(rules.resource(request))
      grant    <- validator.validate(request.jwtAuthorizationGrant).mapError(rules.grantRefused)
      subject  <- subjects.localSubject(grant).someOrFail(rules.unknownSubject)
      access   <- policy.decide(grant, subject, request.scope, resource).mapError(rules.policyRefused(grant, _))
      token    <- tokens.issue(grant, access, client)
    } yield rules.response(token, access, request)
}

object AccessTokenService {

  val layer: URLayer[
    JwtAuthorizationGrantConfig & ClientAuthenticationService & JwtAuthorizationGrantValidationService &
      SubjectTranscriptionService & AuthorizationPolicyService & AccessTokenIssuanceService,
    AccessTokenService
  ] = ZLayer.derive[AccessTokenService]
}
