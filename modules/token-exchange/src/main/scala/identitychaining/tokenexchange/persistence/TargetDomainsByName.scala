package identitychaining.tokenexchange.persistence

import identitychaining.core.domain.*
import identitychaining.tokenexchange.domain.TargetDomain

/** Domains fixed in configuration, for the `InMemoryTargetDomainRepository` of each effect library. */
private[identitychaining] final class TargetDomainsByName private (domains: List[TargetDomain]) {
  private val byResource = domains.flatMap(d => d.resources.toList.map(_ -> d)).toMap
  private val byAudience = domains.flatMap(d => d.audiences.toList.map(_ -> d)).toMap

  def forResource(resource: ResourceUri): Option[TargetDomain] = byResource.get(resource)
  def forAudience(audience: Audience): Option[TargetDomain]    = byAudience.get(audience)
}

private[identitychaining] object TargetDomainsByName {

  /** Refuses two domains with one id, and a `resource` or `audience` value that names two domains. A domain with no
    * `resource` or `audience` value could never be named, so it is refused too.
    */
  def from(domains: List[TargetDomain]): Either[String, TargetDomainsByName] = {
    def clashes(values: TargetDomain => Set[String]): List[String] =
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
    Either.cond(errors.isEmpty, TargetDomainsByName(domains), errors.mkString("; "))
  }
}
