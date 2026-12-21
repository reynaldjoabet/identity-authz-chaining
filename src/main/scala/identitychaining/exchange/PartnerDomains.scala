package identitychaining.exchange

import cats.syntax.all.*

import identitychaining.model.*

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
