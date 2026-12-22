package identitychaining.jwtgrant.service

import identitychaining.core.domain.*
import identitychaining.core.domain.jwtgrant.{AccessTokenRequest, AccessTokenResponse}
import identitychaining.core.domain.oauth.{AccessTokenType, OAuthError}
import identitychaining.jwtgrant.config.JwtAuthorizationGrantConfig
import identitychaining.jwtgrant.domain.{
  GrantedAccess,
  IssuedAccessToken,
  JwtAuthorizationGrantError,
  PolicyDenial,
  ValidatedJwtAuthorizationGrant
}

/** What the `AccessTokenService` of each effect library answers. */
private[identitychaining] final class AccessTokenRules(config: JwtAuthorizationGrantConfig) {

  /** The access token's `aud`. Check it before the grant is validated, which uses the grant up: the client can add the
    * parameter and send the request again.
    */
  def resource(request: AccessTokenRequest): Either[OAuthError, ResourceUri] =
    request.resource.orElse(config.defaultAudience).toRight(OAuthError.invalidTarget("resource is required"))

  def grantRefused(e: JwtAuthorizationGrantError): OAuthError = {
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

  /** RFC 10092 section 2.4.2: a request whose subject this AS cannot identify MUST be denied. */
  def unknownSubject: OAuthError =
    OAuthError.invalidGrant("the subject is not known in this domain").copy(uri = config.errorUri)

  def policyRefused(grant: ValidatedJwtAuthorizationGrant, d: PolicyDenial): OAuthError =
    d match {
      case PolicyDenial.Denied(reason) => OAuthError.invalidGrant(reason).copy(uri = config.errorUri)
      case PolicyDenial.ScopeRefused   =>
        OAuthError.invalidScope(s"none of the requested scope is allowed for ${grant.domain.id}")
      case PolicyDenial.ResourceRefused(r) =>
        OAuthError.invalidTarget(s"users of ${grant.domain.id} may not get tokens for $r").copy(uri = config.errorUri)
    }

  /** The scope is reported only if it differs from the one asked for. */
  def response(token: IssuedAccessToken, access: GrantedAccess, request: AccessTokenRequest): AccessTokenResponse =
    AccessTokenResponse(
      token.token,
      AccessTokenType.Bearer,
      Some(token.expiresInSeconds),
      access.scope.filterNot(s => request.scope.contains(s))
    )
}
