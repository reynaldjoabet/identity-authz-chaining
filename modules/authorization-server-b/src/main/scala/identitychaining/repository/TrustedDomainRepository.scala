package identitychaining.repository

import cats.Applicative
import cats.syntax.all.*

import identitychaining.model.*
import identitychaining.model.jwtgrant.TrustedDomain

/** The domains A whose JWT grants this AS accepts, looked up by the issuer of their AS.
  *
  * Back it with whatever holds the trust relationships; [[TrustedDomainRepository.inMemory]] is for domains fixed in
  * configuration. An issuer names at most one domain, so a grant matches exactly one.
  */
trait TrustedDomainRepository[F[_]] {

  /** The domain whose AS is `issuer`, or None if this AS does not trust it. */
  def forIssuer(issuer: IssuerId): F[Option[TrustedDomain]]
}

object TrustedDomainRepository {

  /** Domains fixed in configuration. Refuses two domains with the same id or the same issuer. */
  def inMemory[F[_]: Applicative](domains: List[TrustedDomain]): Either[String, TrustedDomainRepository[F]] = {
    def dupes(key: TrustedDomain => String): List[String] =
      domains.groupBy(key).collect { case (k, ds) if ds.sizeIs > 1 => k }.toList.sorted
    val ids     = dupes(_.id)
    val issuers = dupes(_.issuer)
    val errors  = List(
      Option.when(ids.nonEmpty)(s"domain ids used more than once: ${ids.mkString(", ")}"),
      Option.when(issuers.nonEmpty)(s"issuers trusted more than once: ${issuers.mkString(", ")}")
    ).flatten
    Either.cond(
      errors.isEmpty, {
        val byIssuer = domains.map(d => d.issuer -> d).toMap
        (issuer: IssuerId) => byIssuer.get(issuer).pure[F]
      },
      errors.mkString("; ")
    )
  }
}
