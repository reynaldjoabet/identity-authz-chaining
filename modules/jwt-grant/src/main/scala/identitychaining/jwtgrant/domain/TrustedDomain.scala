package identitychaining.jwtgrant.domain

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.ExpectedJwtType
import identitychaining.core.domain.keys.KeySource

/** A domain A whose AS this AS accepts JWT grants from. RFC 10092 leaves how trust is set up open (section 2.1); here
  * it is configured, with keys entered by hand or fetched from A's `jwks_uri`.
  *
  * @param issuer
  *   the issuer identifier of A's AS: a grant's `iss` must be exactly this
  * @param keys
  *   where A's AS's verification keys come from
  * @param expectedType
  *   the `typ` A's AS puts on its grants. [[identitychaining.core.domain.jwt.ExpectedJwtType.Untyped]] (none, or `JWT`)
  *   refuses every explicitly typed JWT, such as an access token (`at+jwt`), a WAG or an ID-JAG, so none of them is
  *   accepted as this grant.
  * @param scopes
  *   the most an access token from this domain's grants may carry; None leaves it to the grant. If that has no scope
  *   either, a request for any scope is refused
  * @param resources
  *   the `resource` values this domain's users may get tokens for; None allows any. The config's `defaultAudience` is
  *   held to it too
  * @param copyClaims
  *   the claims of the grant copied into the access token (RFC 10092 section 2.5, "including grant claims")
  */
final case class TrustedDomain(
    id: DomainId,
    issuer: IssuerId,
    keys: KeySource,
    expectedType: ExpectedJwtType = ExpectedJwtType.Untyped,
    scopes: Option[Set[Scope]] = None,
    resources: Option[Set[ResourceUri]] = None,
    copyClaims: Set[ExtraClaimName] = Set.empty
)
