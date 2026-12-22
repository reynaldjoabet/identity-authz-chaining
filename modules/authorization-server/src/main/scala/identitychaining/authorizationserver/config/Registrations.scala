package identitychaining.authorizationserver.config

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import java.nio.charset.StandardCharsets

import identitychaining.clientauth.domain.RegisteredClient
import identitychaining.core.json.{makerConfig, readJson}
import identitychaining.core.syntax.*
import identitychaining.jwtgrant.domain.TrustedDomain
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

  /** Reads the file's contents, or says which entry is wrong and why. */
  def parse(json: String): Either[String, Registrations] =
    for {
      f       <- readJson[File](json.getBytes(StandardCharsets.UTF_8))
      clients <- f.clients.traverseEither(RegisteredClientSettings.toDomain)
      targets <- f.targetDomains.traverseEither(TargetDomainSettings.toDomain)
      trusted <- f.trustedDomains.traverseEither(TrustedDomainSettings.toDomain)
    } yield Registrations(clients, targets, trusted)

  /** Why a server whose file lists neither kind of domain does not start. */
  private[identitychaining] val NoGrantToServe: String =
    "no grant to serve: list target_domains (token exchange), trusted_domains (JWT grant) or both"
}
