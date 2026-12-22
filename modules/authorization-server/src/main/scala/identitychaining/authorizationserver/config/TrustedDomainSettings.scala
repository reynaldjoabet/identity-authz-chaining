package identitychaining.authorizationserver.config

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.ExpectedJwtType
import identitychaining.core.json.makerConfig
import identitychaining.core.syntax.*
import identitychaining.jwtgrant.domain.TrustedDomain

/** A domain A as a registrations file gives it (see [[identitychaining.jwtgrant.domain.TrustedDomain]]).
  *
  * {{{
  * {
  *   "id": "a",
  *   "issuer": "https://as.a.example",
  *   "keys": {"issuer_metadata": "https://as.a.example"},
  *   "scopes": ["read"],
  *   "copy_claims": ["email"]
  * }
  * }}}
  *
  * @param jwtType
  *   the `typ` its grants carry; absent means untyped (`JWT` or no `typ`)
  * @param scopes
  *   the scopes its grants may ask for; absent means those of the grant, and none if it has none
  * @param resources
  *   the resources its grants may name; absent means any
  */
final case class TrustedDomainSettings(
    id: String,
    issuer: String,
    keys: KeySourceSettings,
    jwtType: Option[String] = None,
    scopes: Option[List[String]] = None,
    resources: Option[List[String]] = None,
    copyClaims: List[String] = Nil
)

object TrustedDomainSettings {

  /** The domain these settings describe, or why they describe none. */
  def toDomain(s: TrustedDomainSettings): Either[String, TrustedDomain] =
    (for {
      id     <- DomainId.either(s.id).left.map(e => s"id: $e")
      issuer <- IssuerId.either(s.issuer).left.map(e => s"issuer: $e")
      keys   <- KeySourceSettings.toDomain(s.keys)
      jwtType = s.jwtType.filter(_.nonEmpty).fold(ExpectedJwtType.Untyped)(ExpectedJwtType.Explicit(_))
      scopes     <- s.scopes.traverseEither(parseAll("scope", _)(Scope.either))
      resources  <- s.resources.traverseEither(parseAll("resource", _)(ResourceUri.either))
      copyClaims <- parseAll("claim", s.copyClaims)(ExtraClaimName.either)
    } yield TrustedDomain(id, issuer, keys, jwtType, scopes, resources, copyClaims)).left
      .map(e => s"trusted domain ${s.id}: $e")

  given codec: JsonValueCodec[TrustedDomainSettings] = JsonCodecMaker.make(makerConfig)
}
