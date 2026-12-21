package identitychaining.oauth

import scala.concurrent.duration.*

import identitychaining.model.*

/** Settings of [[RegisteredClients]].
  *
  * @param issuer
  *   this AS's issuer id: a client assertion's `aud` MUST be this value and nothing else (RFC 10070)
  * @param tokenEndpoint
  *   this AS's token endpoint, accepted as `aud` too only if `acceptTokenEndpointAudience`, for clients written before
  *   RFC 10070
  * @param maxAssertionLifetime
  *   local hardening: refuse client assertions whose exp - iat exceeds this
  * @param retryAfter
  *   the `Retry-After` sent when a client's keys cannot be fetched
  */
final case class ClientAuthenticationConfig(
    issuer: IssuerId,
    tokenEndpoint: HttpsUrl,
    acceptTokenEndpointAudience: Boolean = false,
    clockSkew: NonNegativeDuration = NonNegativeDuration(30, SECONDS),
    maxAssertionLifetime: PositiveDuration = PositiveDuration(5, MINUTES),
    allowedAlgorithms: AllowedAlgorithms = AllowedAlgorithms.all,
    maxAssertionBytes: ByteLimit = ByteLimit(16384),
    retryAfter: PositiveDuration = PositiveDuration(30, SECONDS)
)
