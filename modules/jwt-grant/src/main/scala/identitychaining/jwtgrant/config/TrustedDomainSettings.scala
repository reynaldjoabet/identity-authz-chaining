package identitychaining.jwtgrant.config

import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.core.config.KeySourceSettings
import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.ExpectedJwtType
import identitychaining.core.json.makerConfig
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
  *   the scopes its grants may ask for; absent means any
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
  def toDomain(s: TrustedDomainSettings): Either[String, TrustedDomain] = {
    def all[A](field: String, values: List[String])(f: String => Either[String, A]): Either[String, Set[A]] =
      values.traverse(v => f(v).left.map(e => s"$field $v: $e")).map(_.toSet)

    (
      DomainId.either(s.id).left.map(e => s"id: $e"),
      IssuerId.either(s.issuer).left.map(e => s"issuer: $e"),
      KeySourceSettings.toDomain(s.keys),
      s.jwtType.filter(_.nonEmpty).fold(ExpectedJwtType.Untyped)(ExpectedJwtType.Explicit(_)).asRight[String],
      s.scopes.traverse(all("scope", _)(Scope.either)),
      s.resources.traverse(all("resource", _)(ResourceUri.either)),
      all("claim", s.copyClaims)(ExtraClaimName.either)
    ).mapN(TrustedDomain.apply).left.map(e => s"trusted domain ${s.id}: $e")
  }

  given codec: JsonValueCodec[TrustedDomainSettings] = JsonCodecMaker.make(makerConfig)
}
