package identitychaining.jwtgrant.persistence

import cats.Applicative
import cats.syntax.all.*

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.service.ports.TrustedDomainRepository

/** A [[identitychaining.jwtgrant.service.ports.TrustedDomainRepository]] of domains fixed in configuration. */
final class InMemoryTrustedDomainRepository[F[_]: Applicative] private (domains: List[TrustedDomain])
    extends TrustedDomainRepository[F] {
  private val byIssuer = domains.map(d => d.issuer -> d).toMap

  def forIssuer(issuer: IssuerId): F[Option[TrustedDomain]] = byIssuer.get(issuer).pure[F]
}

object InMemoryTrustedDomainRepository {

  /** Refuses two domains with the same id or the same issuer. */
  def apply[F[_]: Applicative](domains: List[TrustedDomain]): Either[String, TrustedDomainRepository[F]] = {
    def duplicates(key: TrustedDomain => String): List[String] =
      domains.groupBy(key).collect { case (k, ds) if ds.sizeIs > 1 => k }.toList.sorted
    val ids     = duplicates(_.id)
    val issuers = duplicates(_.issuer)
    val errors  = List(
      Option.when(ids.nonEmpty)(s"domain ids used more than once: ${ids.mkString(", ")}"),
      Option.when(issuers.nonEmpty)(s"issuers trusted more than once: ${issuers.mkString(", ")}")
    ).flatten
    Either.cond(errors.isEmpty, new InMemoryTrustedDomainRepository[F](domains), errors.mkString("; "))
  }
}
