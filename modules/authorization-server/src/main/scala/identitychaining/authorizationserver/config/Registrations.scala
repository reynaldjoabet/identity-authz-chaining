package identitychaining.authorizationserver.config

import cats.syntax.all.*
import ciris.ConfigDecoder
import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.clientauth.config.RegisteredClientSettings
import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.core.json.makerConfig
import identitychaining.jwtgrant.config.TrustedDomainSettings
import identitychaining.jwtgrant.domain.TrustedDomain
import identitychaining.tokenexchange.config.TargetDomainSettings
import identitychaining.tokenexchange.domain.TargetDomain

/** The clients registered with this AS and the other domains, from the registrations file. Each list of domains turns
  * on one grant:
  *
  *   - `target_domains`: the domains B its clients may chain to. This AS then serves the token exchange.
  *   - `trusted_domains`: the domains A whose grants it accepts. This AS then serves the JWT grant.
  *
  * {{{
  * {
  *   "clients": [{"client_id": "client-a", "secret_sha256": "…"}],
  *   "target_domains": [{"id": "b", "issuer": "https://as.b.example", "resources": ["https://api.b.example/"]}],
  *   "trusted_domains": [{"id": "c", "issuer": "https://as.c.example", "keys": {"issuer_metadata": "https://as.c.example"}}]
  * }
  * }}}
  */
final case class Registrations(
    clients: List[RegisteredClient],
    targetDomains: List[TargetDomain],
    trustedDomains: List[TrustedDomain]
)

object Registrations {

  private final case class File(
      clients: List[RegisteredClientSettings],
      targetDomains: List[TargetDomainSettings] = Nil,
      trustedDomains: List[TrustedDomainSettings] = Nil
  )

  private given JsonValueCodec[File] = JsonCodecMaker.make(makerConfig)

  given ConfigDecoder[String, Registrations] = ConfigDecoders.json[File, Registrations] { f =>
    (
      f.clients.traverse(RegisteredClientSettings.toDomain),
      f.targetDomains.traverse(TargetDomainSettings.toDomain),
      f.trustedDomains.traverse(TrustedDomainSettings.toDomain)
    ).mapN(Registrations.apply)
  }
}
