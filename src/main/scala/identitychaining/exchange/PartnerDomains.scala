package identitychaining.exchange

import cats.syntax.all.*

import identitychaining.model.*

/** What goes in the grant's `aud`: it MUST identify the AS of domain B (RFC 10092 section 2.3.3). */
enum GrantAudience derives CanEqual {

  /** B's issuer identifier (RFC 8414 section 2). */
  case Issuer

  /** B's token endpoint URL (RFC 7523 section 3). */
  case TokenEndpoint(url: HttpsUrl)
}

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
  *   the most a grant for this domain may carry; None leaves it to the `subject_token` and the request
  * @param forwardClaims
  *   the claims of the `subject_token` copied into the grant. Empty by default, for data minimization (RFC 10092
  *   section 2.5): partners have to agree on the names.
  */
final case class PartnerDomain(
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

/** The partner domains, checked so that every `resource` and `audience` value names one domain only. */
final class PartnerDomains private (byResource: Map[String, PartnerDomain], byAudience: Map[String, PartnerDomain]) {

  /** The domain a request names. RFC 8693 lets a request name its target with `resource`, `audience` or both; RFC 10092
    * requires one of them (section 2.3.1). If both are sent they must name the same domain.
    */
  def resolve(resource: Option[ResourceUri], audience: Option[Audience]): Either[String, PartnerDomain] = {
    val byR = resource.traverse(r => byResource.get(r).toRight(s"resource $r is not a known domain"))
    val byA = audience.traverse(a => byAudience.get(a).toRight(s"audience $a is not a known domain"))
    (byR, byA).tupled.flatMap {
      case (None, None)                       => Left("resource or audience is required")
      case (Some(d), None)                    => Right(d)
      case (None, Some(d))                    => Right(d)
      case (Some(r), Some(a)) if r.id == a.id => Right(r)
      case (Some(_), Some(_))                 => Left("resource and audience name different domains")
    }
  }
}

object PartnerDomains {

  /** Refuses two domains with one id, and a `resource` or `audience` value that names two domains. A domain with no
    * `resource` or `audience` value could never be named, so it is refused too.
    */
  def of(domains: List[PartnerDomain]): Either[String, PartnerDomains] = {
    def clashes(values: PartnerDomain => Set[String]): List[String] =
      domains
        .flatMap(d => values(d).toList.map(_ -> d.id))
        .groupBy(_._1)
        .collect {
          case (v, ds) if ds.map(_._2).distinct.sizeIs > 1 => v
        }
        .toList
        .sorted

    val ids       = domains.groupBy(_.id).collect { case (id, ds) if ds.sizeIs > 1 => id: String }.toList.sorted
    val unnamed   = domains.filter(d => d.resources.isEmpty && d.audiences.isEmpty).map(d => d.id: String)
    val resources = clashes(_.resources.map(r => r: String))
    val audiences = clashes(_.audiences.map(a => a: String))
    val errors    = List(
      Option.when(ids.nonEmpty)(s"domain ids used more than once: ${ids.mkString(", ")}"),
      Option.when(unnamed.nonEmpty)(s"domains with no resource or audience: ${unnamed.mkString(", ")}"),
      Option.when(resources.nonEmpty)(s"resources naming several domains: ${resources.mkString(", ")}"),
      Option.when(audiences.nonEmpty)(s"audiences naming several domains: ${audiences.mkString(", ")}")
    ).flatten
    Either.cond(
      errors.isEmpty,
      new PartnerDomains(
        domains.flatMap(d => d.resources.toList.map(r => (r: String) -> d)).toMap,
        domains.flatMap(d => d.audiences.toList.map(a => (a: String) -> d)).toMap
      ),
      errors.mkString("; ")
    )
  }
}
