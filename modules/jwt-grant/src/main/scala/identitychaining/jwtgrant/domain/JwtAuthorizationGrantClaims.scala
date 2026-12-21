package identitychaining.jwtgrant.domain

import java.time.Instant

import identitychaining.core.domain.*

/** The checked contents of a JWT grant.
  *
  * @param scope
  *   the scopes A's AS put in the grant, or None if it has no `scope` claim
  * @param clientId
  *   the `client_id` claim: the client in domain A that asked for the grant (RFC 8693 section 4.3)
  */
final case class JwtAuthorizationGrantClaims(
    issuer: IssuerId,
    subject: Subject,
    audience: List[String],
    expiresAt: Instant,
    issuedAt: Option[Instant],
    jwtId: Option[JwtId],
    scope: Option[Set[Scope]],
    clientId: Option[String],
    claims: Map[ExtraClaimName, AnyRef]
)
