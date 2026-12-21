package identitychaining.redemption

import cats.data.EitherT
import cats.effect.Sync
import cats.syntax.all.*

import identitychaining.IdentityChaining
import identitychaining.model.*
import identitychaining.oauth.*

/** The token endpoint of the AS of domain B for identity chaining (RFC 10092 section 2.4): a `jwt-bearer` request (RFC
  * 7523) that presents the JWT grant from domain A's AS.
  *
  * In order, it checks the client (section 5.5), the request, the grant (RFC 7523 section 3), the subject (it MUST be
  * identified here), and local policy, then issues an access token. There is no refresh token (section 5.4).
  */
final class RedemptionEndpoint[F[_]: Sync](
    config: RedemptionConfig,
    clients: ClientAuthenticator[F],
    validator: GrantValidator[F],
    subjects: SubjectMapper[F],
    policy: AccessPolicy[F],
    tokens: AccessTokenIssuer[F]
) extends GrantHandler[F] {

  private type Result[A] = EitherT[F, OAuthError, A]

  val grantType: String = IdentityChaining.JwtBearerGrantType

  def handle(basic: Option[BasicCredentials], form: Form): F[Either[OAuthError, TokenResponse]] = {
    val flow: Result[TokenResponse] = for {
      grantType <- EitherT.fromEither[F](form.required("grant_type"))
      _         <- EitherT.cond[F](
        grantType == this.grantType,
        (),
        OAuthError.unsupportedGrantType(s"unsupported grant_type $grantType")
      )
      client <- EitherT(clients.authenticate(basic, form))
      _      <- EitherT.cond[F](
        client.isDefined || !config.requireClientAuthentication,
        (),
        OAuthError.invalidClient("client authentication is required", basic.isDefined)
      )
      raw       <- EitherT.fromEither[F](form.required("assertion"))
      assertion <- EitherT.fromEither[F](Assertion.either(raw).leftMap(e => OAuthError.invalidGrant(s"assertion: $e")))
      scope     <- EitherT.fromEither[F](form.scope)
      resource  <- EitherT.fromEither[F](form.resource)
      grant     <- EitherT(validator.validate(assertion)).leftMap(grantError)
      subject   <- EitherT.fromOptionF(
        subjects.localSubject(grant),
        OAuthError.invalidGrant(s"the subject is not known in this domain").copy(uri = config.errorUri)
      )
      access <- EitherT(policy.decide(grant, subject, scope, resource)).leftMap(policyError(grant))
      token  <- EitherT.liftF(tokens.issue(grant, access, client))
    } yield TokenResponse(
      token.token,
      "Bearer",
      token.expiresInSeconds,
      access.scope.filterNot(s => scope.contains(s))
    )
    flow.value
  }

  private def grantError(e: GrantError): OAuthError = {
    import GrantError.*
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

  private def policyError(grant: ValidatedGrant)(d: PolicyDenial): OAuthError =
    d match {
      case PolicyDenial.Denied(reason) => OAuthError.invalidGrant(reason).copy(uri = config.errorUri)
      case PolicyDenial.ScopeRefused   =>
        OAuthError.invalidScope(s"none of the requested scope is allowed for ${grant.domain.id}")
      case PolicyDenial.ResourceRefused(r) =>
        OAuthError.invalidTarget(s"users of ${grant.domain.id} may not get tokens for $r").copy(uri = config.errorUri)
    }
}
