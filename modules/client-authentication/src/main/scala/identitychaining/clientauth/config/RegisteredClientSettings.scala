package identitychaining.clientauth.config

import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.clientauth.domain.{RegisteredClient, RegisteredCredential}
import identitychaining.core.config.KeySourceSettings
import identitychaining.core.domain.*
import identitychaining.core.json.makerConfig

/** A client as a registrations file gives it: an id and exactly one credential.
  *
  * {{{
  * {"client_id": "client-a", "secret_sha256": "9f86d0…", "allow_post": false}
  * {"client_id": "billing", "keys": {"jwks_uri": "https://billing.a.example/jwks"}}
  * }}}
  *
  * @param secretSha256
  *   the SHA-256 of the client secret, as 64 hex digits: the file never holds the secret itself
  * @param allowPost
  *   whether the secret may also be sent in the form body (`client_secret_post`), not only in the Authorization header
  * @param keys
  *   the client's public keys, for `private_key_jwt`
  */
final case class RegisteredClientSettings(
    clientId: String,
    @named("secret_sha256") secretSha256: Option[String] = None,
    allowPost: Boolean = false,
    keys: Option[KeySourceSettings] = None
)

object RegisteredClientSettings {

  /** The registration these settings describe, or why they describe none. */
  def toDomain(settings: RegisteredClientSettings): Either[String, RegisteredClient] = {
    val credential = (settings.secretSha256, settings.keys) match {
      case (Some(hex), None)  => ClientSecretHash.fromHex(hex).map(RegisteredCredential.Secret(_, settings.allowPost))
      case (None, Some(keys)) => KeySourceSettings.toDomain(keys).map(RegisteredCredential.PrivateKeyJwt(_))
      case _                  => Left("give exactly one of secret_sha256 and keys")
    }
    (ClientId.either(settings.clientId).left.map(e => s"client_id: $e"), credential)
      .mapN(RegisteredClient(_, _))
      .left
      .map(e => s"client ${settings.clientId}: $e")
  }

  given codec: JsonValueCodec[RegisteredClientSettings] = JsonCodecMaker.make(makerConfig)
}
