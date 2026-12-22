package identitychaining.jwtgrant.persistence

import cats.Applicative
import cats.syntax.all.*

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.service.TrustedDomainRepository

/** A [[identitychaining.jwtgrant.service.TrustedDomainRepository]] of domains fixed in configuration. */
final class InMemoryTrustedDomainRepository[F[_]: Applicative] private (domains: TrustedDomainsByIssuer)
    extends TrustedDomainRepository[F] {
  def forIssuer(issuer: IssuerId): F[Option[TrustedDomain]] = domains.forIssuer(issuer).pure[F]
}

object InMemoryTrustedDomainRepository {

  /** Refuses two domains with the same id or the same issuer. */
  def apply[F[_]: Applicative](domains: List[TrustedDomain]): Either[String, TrustedDomainRepository[F]] =
    TrustedDomainsByIssuer.from(domains).map(new InMemoryTrustedDomainRepository[F](_))
}
