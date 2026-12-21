package identitychaining.clientauth.config

import scala.concurrent.duration.*

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.ClientAuthMethod

/** Settings of [[identitychaining.clientauth.service.RegisteredClientAuthenticationService]].
  *
  * @param issuer
  *   this AS's issuer id: a client assertion's `aud` MUST be this value and nothing else (RFC 10070)
  * @param tokenEndpoint
  *   this AS's token endpoint, accepted as `aud` too only if `acceptTokenEndpointAudience`, for clients written before
  *   RFC 10070
  * @param methods
  *   the authentication methods accepted, and published as `token_endpoint_auth_methods_supported`. A client that uses
  *   another one is refused, even if its registration would allow it.
  * @param maxAssertionLifetime
  *   local hardening: refuse client assertions whose exp - iat exceeds this
  * @param retryAfter
  *   the `Retry-After` sent when a client's keys cannot be fetched
  */
final case class ClientAuthenticationConfig(
    issuer: IssuerId,
    tokenEndpoint: HttpsUrl,
    acceptTokenEndpointAudience: Boolean = false,
    methods: Set[ClientAuthMethod] = ClientAuthMethod.values.toSet,
    clockSkew: NonNegativeDuration = NonNegativeDuration(30, SECONDS),
    maxAssertionLifetime: PositiveDuration = PositiveDuration(5, MINUTES),
    allowedAlgorithms: AllowedAlgorithms = AllowedAlgorithms.all,
    maxAssertionBytes: ByteLimit = ByteLimit(16384),
    retryAfter: PositiveDuration = PositiveDuration(30, SECONDS)
)
