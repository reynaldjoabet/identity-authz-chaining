package identitychaining.jwtgrant.config

import scala.concurrent.duration.*

import identitychaining.core.domain.*

/** Settings of the AS of domain B. Each value is checked when it is created, so a bad one fails at start-up.
  *
  * @param issuer
  *   this AS's issuer id; a grant's `aud` must name it, or the token endpoint (RFC 10092 section 2.4.2)
  * @param tokenEndpoint
  *   this AS's token endpoint URL, accepted as `aud` if `acceptTokenEndpointAsAudience`
  * @param requireSingleAudience
  *   refuse a grant whose `aud` names more than this AS. RFC 10092 section 2.3.3 recommends one; a grant for several
  *   domains is one that another of them could present here.
  * @param requireJwtId
  *   refuse a grant without `jti`, so that each grant can be used only once (section 5.5)
  * @param requireIssuedAt
  *   refuse a grant without `iat`, so that its lifetime can be checked
  * @param clockSkew
  *   how far this AS's clock may be from A's when checking `exp`, `iat` and `nbf`
  * @param maxGrantLifetime
  *   local hardening, not in the RFC: refuse grants whose exp - iat exceeds this
  * @param requireClientAuthentication
  *   refuse clients that do not authenticate. Section 5.5 lists client authentication as a mitigation for a grant that
  *   leaks, so this is on by default; turn it off only if clients of A are not registered here.
  * @param accessTokenTtl
  *   how long access tokens live. The RFC's example uses 60 seconds.
  * @param defaultAudience
  *   the access token's `aud` when the request has no `resource`. None refuses such requests, since RFC 9068 requires
  *   an `aud`. A domain limited to some `resources` gets it only if they include it.
  * @param errorUri
  *   link for errors an administrator can resolve
  * @param retryAfter
  *   the `Retry-After` sent with `temporarily_unavailable` (503) when a domain's keys cannot be fetched. Keep it at the
  *   key resolver's `minRefreshInterval`: no new fetch is made before then.
  */
final case class JwtAuthorizationGrantConfig(
    issuer: IssuerId,
    tokenEndpoint: HttpsUrl,
    acceptTokenEndpointAsAudience: Boolean = true,
    requireSingleAudience: Boolean = true,
    requireJwtId: Boolean = true,
    requireIssuedAt: Boolean = true,
    clockSkew: NonNegativeDuration = NonNegativeDuration(30, SECONDS),
    maxGrantLifetime: PositiveDuration = PositiveDuration(5, MINUTES),
    allowedAlgorithms: AllowedAlgorithms = AllowedAlgorithms.all,
    maxAssertionBytes: ByteLimit = ByteLimit(16384),
    requireClientAuthentication: Boolean = true,
    accessTokenTtl: PositiveDuration = PositiveDuration(5, MINUTES),
    defaultAudience: Option[ResourceUri] = None,
    errorUri: Option[HttpsUrl] = None,
    retryAfter: PositiveDuration = PositiveDuration(30, SECONDS)
)
