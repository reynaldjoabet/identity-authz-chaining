package identitychaining.redemption

import identitychaining.jwt.ExpectedType
import identitychaining.keys.KeySource
import identitychaining.model.*

/** A domain A whose AS this AS accepts JWT grants from. RFC 10092 leaves how trust is set up open (section 2.1); here
  * it is configured, with keys entered by hand or fetched from A's `jwks_uri`.
  *
  * @param issuer
  *   the issuer identifier of A's AS: a grant's `iss` must be exactly this
  * @param keys
  *   where A's AS's verification keys come from
  * @param expectedType
  *   the `typ` A's AS puts on its grants. [[ExpectedType.Untyped]] (none, or `JWT`) refuses every explicitly typed JWT,
  *   such as an access token (`at+jwt`), a WAG or an ID-JAG, so none of them is accepted as this grant.
  * @param scopes
  *   the most an access token from this domain's grants may carry; None leaves it to the grant and the request
  * @param resources
  *   the `resource` values this domain's users may get tokens for; None allows any
  * @param copyClaims
  *   the claims of the grant copied into the access token (RFC 10092 section 2.5, "including grant claims")
  */
final case class TrustedDomain(
    id: DomainId,
    issuer: IssuerId,
    keys: KeySource,
    expectedType: ExpectedType = ExpectedType.Untyped,
    scopes: Option[Set[Scope]] = None,
    resources: Option[Set[ResourceUri]] = None,
    copyClaims: Set[ExtraClaimName] = Set.empty
)

/** The trusted domains, looked up by issuer. */
final class TrustedDomains private (byIssuer: Map[String, TrustedDomain]) {
  def forIssuer(iss: String): Option[TrustedDomain] = byIssuer.get(iss)
}

object TrustedDomains {

  /** Refuses two domains with the same id or the same issuer: a grant must match exactly one domain. */
  def of(domains: List[TrustedDomain]): Either[String, TrustedDomains] = {
    def dupes(key: TrustedDomain => String): List[String] =
      domains.groupBy(key).collect { case (k, ds) if ds.sizeIs > 1 => k }.toList.sorted
    val ids     = dupes(_.id)
    val issuers = dupes(_.issuer)
    val errors  = List(
      Option.when(ids.nonEmpty)(s"domain ids used more than once: ${ids.mkString(", ")}"),
      Option.when(issuers.nonEmpty)(s"issuers trusted more than once: ${issuers.mkString(", ")}")
    ).flatten
    Either.cond(
      errors.isEmpty,
      new TrustedDomains(domains.map(d => (d.issuer: String) -> d).toMap),
      errors.mkString("; ")
    )
  }
}
