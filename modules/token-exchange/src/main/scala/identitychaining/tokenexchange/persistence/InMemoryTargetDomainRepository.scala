package identitychaining.tokenexchange.persistence

import cats.Applicative
import cats.syntax.all.*

import identitychaining.core.domain.*
import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.tokenexchange.service.ports.TargetDomainRepository

/** A [[identitychaining.tokenexchange.service.ports.TargetDomainRepository]] of domains fixed in configuration. */
final class InMemoryTargetDomainRepository[F[_]: Applicative] private (domains: List[TargetDomain])
    extends TargetDomainRepository[F] {
  private val byResource = domains.flatMap(d => d.resources.toList.map(_ -> d)).toMap
  private val byAudience = domains.flatMap(d => d.audiences.toList.map(_ -> d)).toMap

  def forResource(resource: ResourceUri): F[Option[TargetDomain]] = byResource.get(resource).pure[F]
  def forAudience(audience: Audience): F[Option[TargetDomain]]    = byAudience.get(audience).pure[F]
}

object InMemoryTargetDomainRepository {

  /** Refuses two domains with one id, and a `resource` or `audience` value that names two domains. A domain with no
    * `resource` or `audience` value could never be named, so it is refused too.
    */
  def apply[F[_]: Applicative](domains: List[TargetDomain]): Either[String, TargetDomainRepository[F]] = {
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
    Either.cond(errors.isEmpty, new InMemoryTargetDomainRepository[F](domains), errors.mkString("; "))
  }
}
