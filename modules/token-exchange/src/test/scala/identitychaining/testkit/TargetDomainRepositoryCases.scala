package identitychaining.testkit

import identitychaining.core.domain.*
import identitychaining.tokenexchange.domain.{GrantAudience, TargetDomain}
import identitychaining.testkit.DomainA.*
import identitychaining.testkit.TestValues.*

/** What every `TargetDomainRepository` must do, whatever it stores the domains in. The cats and the ZIO tests both run
  * these.
  */
object TargetDomainRepositoryCases {

  private def resource(url: String): ResourceUri = valid(ResourceUri.either(url))

  private val fullApi  = resource("https://api.full.example/")
  private val fullApi2 = resource("https://api2.full.example/")

  /** Every field set, so a store that drops one is noticed. */
  private val full = TargetDomain(
    DomainId("full"),
    valid(IssuerId.either("https://as.full.example")),
    GrantAudience.TokenEndpoint(valid(HttpsUrl.either("https://as.full.example/token"))),
    resources = Set(fullApi, fullApi2),
    audiences = Set(Audience("full.example")),
    allowedClients = Some(Set(clientId, otherClient)),
    scopes = Some(scopes("read", "write")),
    forwardClaims = Set(ExtraClaimName("email"), ExtraClaimName("locale"))
  )

  /** An empty set allows nothing, and None leaves it open: a store must not mix them up. */
  private val nothingAllowed = TargetDomain(
    DomainId("nothing"),
    valid(IssuerId.either("https://as.nothing.example")),
    audiences = Set(Audience("nothing.example")),
    allowedClients = Some(Set.empty),
    scopes = Some(Set.empty)
  )

  val targets: List[TargetDomain] = List(targetB, full, nothingAllowed)

  /** What is looked up in a repository of the `targets`, and what it must find. */
  val byResource: List[(String, ResourceUri, Option[TargetDomain])] = List(
    ("finds a domain by its resource, as it was given", bAsResource, Some(targetB)),
    ("finds a domain by the first of two resources", fullApi, Some(full)),
    ("finds a domain by the second of two resources", fullApi2, Some(full)),
    ("finds nothing for a resource that names no domain", bApi, None),
    ("tells resources apart by a slash at the end", resource(s"$bAsResource/"), None),
    ("does not take an audience for a resource", resource("urn:full.example"), None)
  )

  val byAudience: List[(String, Audience, Option[TargetDomain])] = List(
    ("finds a domain by its audience, as it was given", Audience("b.example"), Some(targetB)),
    ("keeps an empty limit apart from no limit", Audience("nothing.example"), Some(nothingAllowed)),
    ("finds nothing for an audience that names no domain", Audience("c.example"), None),
    ("tells audiences apart by case", Audience("B.example"), None),
    ("does not take a resource for an audience", Audience("https://as.b.example/auth"), None)
  )

  /** Domains that cannot all be targets. */
  val refused: List[(String, List[TargetDomain])] = {
    val c = DomainId("c")
    List(
      "a resource that names two domains"  -> List(targetB, TargetDomain(c, bIssuer, resources = Set(bAsResource))),
      "an audience that names two domains" -> List(
        targetB,
        TargetDomain(c, bIssuer, audiences = Set(Audience("b.example")))
      ),
      "a domain id used twice"                -> List(targetB, full.copy(id = targetB.id)),
      "a domain with no resource or audience" -> List(TargetDomain(c, bIssuer))
    )
  }
}
