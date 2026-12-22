package identitychaining.authorizationserver.config

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import com.nimbusds.jose.jwk.JWKSet
import java.nio.charset.StandardCharsets
import scala.util.Try

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.core.json.makerConfig

/** How a registrations file gives a party's keys: exactly one of
  *
  *   - `jwks`: the JWK Set itself, entered by an administrator;
  *   - `jwks_uri`: an https URL to fetch it from;
  *   - `issuer_metadata`: an issuer, whose metadata (RFC 8414) names the `jwks_uri`.
  *
  * {{{
  * {"jwks_uri": "https://as.a.example/jwks"}
  * }}}
  */
final case class KeySourceSettings(
    jwks: Option[JWKSet] = None,
    jwksUri: Option[String] = None,
    issuerMetadata: Option[String] = None
)

object KeySourceSettings {

  /** The [[identitychaining.core.domain.keys.KeySource]] these settings name, or why they name none. */
  def toDomain(settings: KeySourceSettings): Either[String, KeySource] = settings match {
    case KeySourceSettings(Some(set), None, None) => VerificationKeys.dropWeak(set).map(KeySource.Static(_))
    case KeySourceSettings(None, Some(url), None) =>
      HttpsUrl.either(url).map(u => KeySource.Remote(RemoteKeyLocation.JwksUrl(u))).left.map(e => s"jwks_uri: $e")
    case KeySourceSettings(None, None, Some(issuer)) =>
      IssuerId
        .either(issuer)
        .map(i => KeySource.Remote(RemoteKeyLocation.FromMetadata(i)))
        .left
        .map(e => s"issuer_metadata: $e")
    case _ => Left("keys: give exactly one of jwks, jwks_uri and issuer_metadata")
  }

  // A JWK Set is read as raw JSON and parsed by Nimbus, which knows the key types. Only public keys are kept.
  private given JsonValueCodec[JWKSet] = new JsonValueCodec[JWKSet] {
    def nullValue: JWKSet = null.asInstanceOf[JWKSet]

    def encodeValue(x: JWKSet, out: JsonWriter): Unit =
      out.writeRawVal(x.toPublicJWKSet.toString.getBytes(StandardCharsets.UTF_8))

    def decodeValue(in: JsonReader, default: JWKSet): JWKSet =
      Try(JWKSet.parse(String(in.readRawValAsBytes(), StandardCharsets.UTF_8))).toOption
        .map(_.toPublicJWKSet)
        .getOrElse(in.decodeError("jwks: Should be a JWK Set"))
  }

  given codec: JsonValueCodec[KeySourceSettings] = JsonCodecMaker.make(makerConfig)
}
