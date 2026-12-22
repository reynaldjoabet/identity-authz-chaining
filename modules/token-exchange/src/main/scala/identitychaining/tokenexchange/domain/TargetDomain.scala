package identitychaining.tokenexchange.domain

import identitychaining.core.domain.*

/** A domain B that clients of this AS may chain to.
  *
  * @param issuer
  *   the issuer identifier of B's AS
  * @param audience
  *   how the grant's single `aud` names B's AS. One value, as RFC 10092 section 2.3.3 recommends: a grant for several
  *   domains could be passed on by one of them to another.
  * @param resources
  *   the `resource` values that name this domain, e.g. the URI of B's AS. Requests name the target with these or with
  *   `audiences`.
  * @param audiences
  *   the `audience` values (RFC 8693 section 2.1) that name this domain
  * @param allowedClients
  *   the clients that may chain to this domain; None lets any client that passes client authentication
  * @param scopes
  *   the most a grant for this domain may carry; None leaves it to the `subject_token`. If that has no scope either, a
  *   request for any scope is refused
  * @param forwardClaims
  *   the claims of the `subject_token` copied into the grant. Empty by default, for data minimization (RFC 10092
  *   section 2.5): targets have to agree on the names.
  */
final case class TargetDomain(
    id: DomainId,
    issuer: IssuerId,
    audience: GrantAudience = GrantAudience.Issuer,
    resources: Set[ResourceUri] = Set.empty,
    audiences: Set[Audience] = Set.empty,
    allowedClients: Option[Set[ClientId]] = None,
    scopes: Option[Set[Scope]] = None,
    forwardClaims: Set[ExtraClaimName] = Set.empty
) {

  /** The grant's `aud`. */
  def audienceValue: String = audience match {
    case GrantAudience.Issuer             => issuer
    case GrantAudience.TokenEndpoint(url) => url
  }
}
