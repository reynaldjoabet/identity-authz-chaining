package identitychaining.core.domain.jwtgrant

import cats.syntax.all.*

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.{GrantType, OAuthError, TokenRequestForm}

/** The access token request (RFC 7523 section 2.1; RFC 10092 section 2.4.1) that presents the JWT authorization grant
  * to domain B's AS. The client writes it with [[toForm]] and B's token endpoint reads it with
  * [[AccessTokenRequest.from]].
  *
  * @param resource
  *   the API the access token is for (RFC 8707)
  */
private[identitychaining] final case class AccessTokenRequest(
    jwtAuthorizationGrant: Assertion,
    scope: Option[Set[Scope]],
    resource: Option[ResourceUri]
) {

  /** The form parameters, `grant_type` included. Client authentication is added by the client. */
  def toForm: List[(String, String)] =
    List(
      "grant_type" -> GrantType.JwtBearer.value,
      "assertion"  -> jwtAuthorizationGrant.value
    ) ++ scope.map(s => "scope" -> Scope.render(s)) ++ resource.map(r => "resource" -> (r: String))
}

private[identitychaining] object AccessTokenRequest {

  /** The request's parameters. `grant_type` is checked before; a malformed `assertion` is `invalid_grant` (RFC 7523
    * section 3.1).
    */
  def from(form: TokenRequestForm): Either[OAuthError, AccessTokenRequest] =
    for {
      raw       <- form.required("assertion")
      assertion <- Assertion.either(raw).leftMap(e => OAuthError.invalidGrant(s"assertion: $e"))
      scope     <- form.scope
      resource  <- form.resource
    } yield AccessTokenRequest(assertion, scope, resource)
}
