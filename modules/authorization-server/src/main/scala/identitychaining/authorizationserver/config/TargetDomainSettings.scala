package identitychaining.authorizationserver.config

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.core.domain.*
import identitychaining.core.json.makerConfig
import identitychaining.core.syntax.*
import identitychaining.tokenexchange.domain.{GrantAudience, TargetDomain}

/** A domain B as a registrations file gives it (see [[identitychaining.tokenexchange.domain.TargetDomain]]).
  *
  * {{{
  * {
  *   "id": "b",
  *   "issuer": "https://as.b.example",
  *   "resources": ["https://api.b.example/"],
  *   "audiences": ["b.example"],
  *   "allowed_clients": ["client-a"],
  *   "forward_claims": ["email"]
  * }
  * }}}
  *
  * @param audienceTokenEndpoint
  *   when set, the grant's `aud` is B's token endpoint at this URL rather than B's issuer
  * @param allowedClients
  *   the clients that may chain to this domain; absent means every client
  * @param scopes
  *   the scopes a grant for this domain may carry; absent means those of the `subject_token`, and none if it has none
  */
final case class TargetDomainSettings(
    id: String,
    issuer: String,
    audienceTokenEndpoint: Option[String] = None,
    resources: List[String] = Nil,
    audiences: List[String] = Nil,
    allowedClients: Option[List[String]] = None,
    scopes: Option[List[String]] = None,
    forwardClaims: List[String] = Nil
)

object TargetDomainSettings {

  /** The domain these settings describe, or why they describe none. */
  def toDomain(s: TargetDomainSettings): Either[String, TargetDomain] =
    (for {
      id       <- DomainId.either(s.id).left.map(e => s"id: $e")
      issuer   <- IssuerId.either(s.issuer).left.map(e => s"issuer: $e")
      audience <- s.audienceTokenEndpoint
        .traverseEither(HttpsUrl.either(_).left.map(e => s"audience_token_endpoint: $e"))
        .map(_.fold(GrantAudience.Issuer)(GrantAudience.TokenEndpoint(_)))
      resources      <- parseAll("resource", s.resources)(ResourceUri.either)
      audiences      <- parseAll("audience", s.audiences)(Audience.either)
      allowedClients <- s.allowedClients.traverseEither(parseAll("allowed client", _)(ClientId.either))
      scopes         <- s.scopes.traverseEither(parseAll("scope", _)(Scope.either))
      forwardClaims  <- parseAll("claim", s.forwardClaims)(ExtraClaimName.either)
    } yield TargetDomain(id, issuer, audience, resources, audiences, allowedClients, scopes, forwardClaims)).left
      .map(e => s"target domain ${s.id}: $e")

  given codec: JsonValueCodec[TargetDomainSettings] = JsonCodecMaker.make(makerConfig)
}
