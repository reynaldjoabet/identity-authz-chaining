package identitychaining.authorizationserver.config

import ciris.{ConfigDecoder, ConfigError}
import com.comcast.ip4s.{Host, Port}
import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import com.nimbusds.jose.jwk.JWK
import java.nio.charset.StandardCharsets
import scala.util.Try

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.core.json.readJson

/** Reading configuration values with ciris. Each decoder checks the value the way the domain type does, and its message
  * names the setting but never repeats the value: a setting may hold a key.
  */
object ConfigDecoders {

  given ConfigDecoder[String, IssuerId] = checked(IssuerId.either)
  given ConfigDecoder[String, HttpsUrl] = checked(HttpsUrl.either)
  given ConfigDecoder[String, Host]     = checked(s => Host.fromString(s).toRight("Should be a host name or address"))
  given ConfigDecoder[String, Port]     =
    checked(s => s.toIntOption.flatMap(Port.fromInt).toRight("Should be a port number from 0 to 65535"))

  /** A private key as a JWK in JSON, with a `kid` (see [[identitychaining.core.domain.jwt.SigningKey.from]]). */
  given ConfigDecoder[String, SigningKey] = checked { s =>
    Try(JWK.parse(s)).toEither.left.map(_ => "Should be a JWK as JSON").flatMap(SigningKey.from)
  }

  /** A JSON document read as a `W`, then checked and converted by `from`. */
  def json[W: JsonValueCodec, A](from: W => Either[String, A]): ConfigDecoder[String, A] =
    checked(s => readJson[W](s.getBytes(StandardCharsets.UTF_8)).flatMap(from))

  private def checked[A](from: String => Either[String, A]): ConfigDecoder[String, A] =
    ConfigDecoder[String].mapEither { (key, value) =>
      from(value).left.map(e => ConfigError(key.fold(e)(k => s"${k.description}: $e")))
    }
}
