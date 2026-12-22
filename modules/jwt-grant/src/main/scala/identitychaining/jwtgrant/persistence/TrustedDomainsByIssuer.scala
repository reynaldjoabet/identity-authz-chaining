package identitychaining.jwtgrant.persistence

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.TrustedDomain

/** Domains fixed in configuration, for the `InMemoryTrustedDomainRepository` of each effect library. */
private[identitychaining] final class TrustedDomainsByIssuer private (domains: Map[IssuerId, TrustedDomain]) {
  def forIssuer(issuer: IssuerId): Option[TrustedDomain] = domains.get(issuer)
}

private[identitychaining] object TrustedDomainsByIssuer {

  /** Refuses two domains with the same id or the same issuer. */
  def from(domains: List[TrustedDomain]): Either[String, TrustedDomainsByIssuer] = {
    def duplicates(key: TrustedDomain => String): List[String] =
      domains.groupBy(key).collect { case (k, ds) if ds.sizeIs > 1 => k }.toList.sorted
    val ids     = duplicates(_.id)
    val issuers = duplicates(_.issuer)
    val errors  = List(
      Option.when(ids.nonEmpty)(s"domain ids used more than once: ${ids.mkString(", ")}"),
      Option.when(issuers.nonEmpty)(s"issuers trusted more than once: ${issuers.mkString(", ")}")
    ).flatten
    Either.cond(
      errors.isEmpty,
      TrustedDomainsByIssuer(domains.map(d => d.issuer -> d).toMap),
      errors.mkString("; ")
    )
  }
}
