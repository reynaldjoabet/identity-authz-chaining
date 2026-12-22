package identitychaining.zio.jwtgrant.persistence

import zio.{Layer, UIO, ZIO, ZLayer}

import identitychaining.core.domain.*
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.jwtgrant.persistence.TrustedDomainsByIssuer
import identitychaining.zio.jwtgrant.service.TrustedDomainRepository

/** A [[identitychaining.zio.jwtgrant.service.TrustedDomainRepository]] of domains fixed in configuration. */
final class InMemoryTrustedDomainRepository private (domains: TrustedDomainsByIssuer) extends TrustedDomainRepository {
  def forIssuer(issuer: IssuerId): UIO[Option[TrustedDomain]] = ZIO.succeed(domains.forIssuer(issuer))
}

object InMemoryTrustedDomainRepository {

  /** Refuses two domains with the same id or the same issuer. */
  def apply(domains: List[TrustedDomain]): Either[String, TrustedDomainRepository] =
    TrustedDomainsByIssuer.from(domains).map(new InMemoryTrustedDomainRepository(_))

  def layer(domains: List[TrustedDomain]): Layer[String, TrustedDomainRepository] =
    ZLayer.fromZIO(ZIO.fromEither(apply(domains)))
}
