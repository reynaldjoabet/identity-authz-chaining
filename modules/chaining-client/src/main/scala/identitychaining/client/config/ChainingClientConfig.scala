package identitychaining.client.config

import scala.concurrent.duration.*

import identitychaining.client.domain.{ClientCredentials, RemoteAuthorizationServer}
import identitychaining.core.domain.*

/** Settings of a client in domain A that chains to other domains.
  *
  * @param domainA
  *   domain A's AS: where the client exchanges its token for a JWT grant
  * @param domainACredentials
  *   how the client authenticates to `domainA`
  * @param domainBCredentials
  *   how the client authenticates to each domain B's AS, by issuer. A domain B with no entry is refused before any
  *   request is made, so a grant is never sent where the client has no registration. Use
  *   [[identitychaining.client.domain.ClientCredentials.Anonymous]] for an AS that does not authenticate clients.
  * @param staticAuthorizationServers
  *   domain B's AS per resource, for resources that publish no RFC 9728 metadata (RFC 10092 section 2.2, second
  *   option). Resources not listed are discovered.
  * @param subjectTokenType
  *   the `subject_token_type` [[identitychaining.client.service.ChainingClientService.chain]] sends
  * @param maxBodyBytes
  *   the largest response read from any AS or resource
  * @param timeout
  *   how long one request may take
  * @param assertionLifetime
  *   how long a `private_key_jwt` client assertion is valid
  */
final case class ChainingClientConfig(
    domainA: RemoteAuthorizationServer,
    domainACredentials: ClientCredentials,
    domainBCredentials: Map[IssuerId, ClientCredentials],
    staticAuthorizationServers: Map[HttpsUrl, RemoteAuthorizationServer] = Map.empty,
    subjectTokenType: TokenTypeId = TokenTypeId.AccessToken,
    maxBodyBytes: ByteLimit = ByteLimit(256 * 1024),
    timeout: PositiveDuration = PositiveDuration(10, SECONDS),
    assertionLifetime: PositiveDuration = PositiveDuration(60, SECONDS)
)
