package identitychaining.tokenexchange.config

import scala.concurrent.duration.*

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.KeySource

/** Which access tokens of its own an AS takes as a `subject_token`.
  *
  * @param issuer
  *   this AS's issuer id: the tokens' `iss`
  * @param keys
  *   this AS's own verification keys
  * @param requireSameClient
  *   refuse a token that was issued to another client than the one that sends it (RFC 10092 section 5.3)
  */
final case class SelfIssuedAccessTokenConfig(
    issuer: IssuerId,
    keys: KeySource,
    requireSameClient: Boolean = true,
    clockSkew: NonNegativeDuration = NonNegativeDuration(30, SECONDS),
    allowedAlgorithms: AllowedAlgorithms = AllowedAlgorithms.all,
    maxTokenBytes: ByteLimit = ByteLimit(16384)
)
