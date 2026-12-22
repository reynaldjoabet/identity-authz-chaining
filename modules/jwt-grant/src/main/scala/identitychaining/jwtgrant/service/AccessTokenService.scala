package identitychaining.jwtgrant.service

import cats.data.EitherT
import cats.effect.Sync
import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

import identitychaining.clientauth.service.ClientAuthenticationService
import identitychaining.core.domain.jwtgrant.{AccessTokenRequest, AccessTokenResponse}
import identitychaining.core.domain.oauth.{AccessTokenType, BasicCredentials, GrantType, OAuthError, TokenRequestForm}
import identitychaining.core.service.GrantTypeService
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.{JwtAuthorizationGrantError, PolicyDenial, ValidatedJwtAuthorizationGrant}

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

  val grantType: GrantType = GrantType.JwtBearer

  val responseCodec: JsonValueCodec[AccessTokenResponse] = AccessTokenResponse.codec

  def handle(
      basic: Option[BasicCredentials],
      form: TokenRequestForm
  ): F[Either[OAuthError, AccessTokenResponse]] = {
    val flow: Result[AccessTokenResponse] = for {
      grantType <- EitherT.fromEither[F](form.required("grant_type"))
      _         <- EitherT.cond[F](
        grantType == this.grantType.value,
        (),
        OAuthError.unsupportedGrantType(s"unsupported grant_type $grantType")
      )
      client <- EitherT(clients.authenticate(basic, form))
      _      <- EitherT.cond[F](
        client.isDefined || !config.requireClientAuthentication,
        (),
        OAuthError.invalidClient("client authentication is required", basic.isDefined)
      )
      request <- EitherT.fromEither[F](AccessTokenRequest.from(form))
      // Before the grant is validated, which uses it up: the client can add the parameter and send it again.
      resource <- EitherT.fromOption[F](
        request.resource.orElse(config.defaultAudience),
        OAuthError.invalidTarget("resource is required")
      )
      grant   <- EitherT(validator.validate(request.jwtAuthorizationGrant)).leftMap(grantError)
      subject <- EitherT.fromOptionF(
        subjects.localSubject(grant),
        OAuthError.invalidGrant(s"the subject is not known in this domain").copy(uri = config.errorUri)
      )
      access <- EitherT(policy.decide(grant, subject, request.scope, resource)).leftMap(policyError(grant))
      token  <- EitherT.liftF(tokens.issue(grant, access, client))
    } yield AccessTokenResponse(
      token.token,
      AccessTokenType.Bearer,
      Some(token.expiresInSeconds),
      access.scope.filterNot(s => request.scope.contains(s))
    )
    flow.value
  }

  private def grantError(e: JwtAuthorizationGrantError): OAuthError = {
    import JwtAuthorizationGrantError.*
    e match {
      case Malformed(reason)    => OAuthError.invalidGrant(s"malformed grant: $reason")
      case UntrustedIssuer(iss) => OAuthError.invalidGrant(s"$iss is not a trusted domain").copy(uri = config.errorUri)
      case WrongType(found)     => OAuthError.invalidGrant(s"grant typ ${found.getOrElse("(none)")} not accepted")
      case DisallowedAlgorithm(a) => OAuthError.invalidGrant(s"signing algorithm $a not accepted")
      case NoMatchingKey          => OAuthError.invalidGrant("no key of the issuing domain matches the grant header")
      case BadSignature           => OAuthError.invalidGrant("signature does not verify")
      case KeysUnavailable(r)     =>
        OAuthError.keysUnavailable(s"keys of the issuing domain unavailable: $r", config.retryAfter)
      case InvalidClaims(reason) => OAuthError.invalidGrant(reason)
      case Expired               => OAuthError.invalidGrant("grant has expired")
      case Replayed              => OAuthError.invalidGrant("grant was already used")
    }
  }

  private def policyError(grant: ValidatedJwtAuthorizationGrant)(d: PolicyDenial): OAuthError =
    d match {
      case PolicyDenial.Denied(reason) => OAuthError.invalidGrant(reason).copy(uri = config.errorUri)
      case PolicyDenial.ScopeRefused   =>
        OAuthError.invalidScope(s"none of the requested scope is allowed for ${grant.domain.id}")
      case PolicyDenial.ResourceRefused(r) =>
        OAuthError.invalidTarget(s"users of ${grant.domain.id} may not get tokens for $r").copy(uri = config.errorUri)
    }
}
