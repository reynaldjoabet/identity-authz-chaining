package identitychaining.redemption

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
