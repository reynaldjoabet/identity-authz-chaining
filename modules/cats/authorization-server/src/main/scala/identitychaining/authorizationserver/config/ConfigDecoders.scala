package identitychaining.authorizationserver.config

import ciris.{ConfigDecoder, ConfigError}
import com.comcast.ip4s.{Host, Port}

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.core.http.OutgoingAddresses

/** Reading configuration values with ciris. Each decoder checks the value the way the domain type does, and its message
  * names the setting but never repeats the value: a setting may hold a key.
  */
object ConfigDecoders {

  given ConfigDecoder[String, IssuerId] = checked(IssuerId.either)
  given ConfigDecoder[String, HttpsUrl] = checked(HttpsUrl.either)
  given ConfigDecoder[String, Host]     = checked(s => Host.fromString(s).toRight("Should be a host name or address"))
  given ConfigDecoder[String, Port]     =
    checked(s => s.toIntOption.flatMap(Port.fromInt).toRight("Should be a port number from 0 to 65535"))

  given ConfigDecoder[String, Environment]       = checked(Environment.parse)
  given ConfigDecoder[String, OutgoingAddresses] = checked(OutgoingAddressesSetting.parse)
  given ConfigDecoder[String, PositiveDuration]  = checked(ShutdownDrainSetting.parse)
  given ConfigDecoder[String, TokenRequestLimit] = checked(TokenRequestLimitSetting.parse)

  given ConfigDecoder[String, SigningKey]    = checked(SigningKeySetting.parse)
  given ConfigDecoder[String, Registrations] = checked(Registrations.parse)

  private def checked[A](from: String => Either[String, A]): ConfigDecoder[String, A] =
    ConfigDecoder[String].mapEither { (key, value) =>
      from(value).left.map(e => ConfigError(key.fold(e)(k => s"${k.description}: $e")))
    }
}
