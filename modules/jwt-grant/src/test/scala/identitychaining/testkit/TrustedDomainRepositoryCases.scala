package identitychaining.testkit

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.ExpectedJwtType
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.testkit.DomainB.*
import identitychaining.testkit.TestValues.*

/** What every `TrustedDomainRepository` must do, whatever it stores the domains in. The cats and the ZIO tests both run
  * these.
  */
object TrustedDomainRepositoryCases {

  private def issuer(url: String): IssuerId = valid(IssuerId.either(url))

  /** Every field set, so a store that drops one is noticed. */
  private val full = TrustedDomain(
    DomainId("full"),
    issuer("https://as.full.example"),
    KeySource.Remote(RemoteKeyLocation.JwksUrl(aJwksUri)),
    ExpectedJwtType.Explicit("chaining+jwt"),
    scopes = Some(scopes("read", "write")),
    resources = Some(Set(bApi)),
    copyClaims = Set(ExtraClaimName("email"), ExtraClaimName("locale"))
  )

  /** An empty set allows nothing, and None leaves it open: a store must not mix them up. */
  private val nothingAllowed = TrustedDomain(
    DomainId("nothing"),
    issuer("https://as.nothing.example"),
    KeySource.Remote(RemoteKeyLocation.FromMetadata(issuer("https://as.nothing.example"))),
    scopes = Some(Set.empty),
    resources = Some(Set.empty)
  )

  val trusted: List[TrustedDomain] = List(trustedA, full, nothingAllowed)

  /** What is looked up in a repository of the `trusted` domains, and what it must find. */
  val lookups: List[(String, IssuerId, Option[TrustedDomain])] =
    trusted.map(domain => (s"finds domain ${domain.id} by its issuer, as it was given", domain.issuer, Some(domain))) ++
      List(
        ("finds nothing for an issuer it does not trust", bIssuer, None),
        ("tells issuers apart by case", issuer("https://as.a.example/AUTH"), None),
        ("tells issuers apart by a slash at the end", issuer(s"$aIssuer/"), None)
      )

  /** Domains that cannot all be trusted. */
  val refused: List[(String, List[TrustedDomain])] = List(
    "an issuer trusted twice" -> List(trustedA, trustedA.copy(id = DomainId("a2"))),
    "a domain id used twice"  -> List(trustedA, full.copy(id = trustedA.id))
  )
}
