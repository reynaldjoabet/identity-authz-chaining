package identitychaining.authorizationserver.config

import cats.syntax.all.*
import ciris.*
import java.nio.file.Paths

import identitychaining.authorizationserver.config.ConfigDecoders.given

/** The configuration: the [[ServerSettings]] from environment variables, and `REGISTRATIONS_FILE`, the path of a JSON
  * file with the clients and the other domains (see [[Registrations]]).
  */
final case class AppConfig(server: ServerSettings, registrations: Registrations)

object AppConfig {

  val fromEnv: ConfigValue[Effect, AppConfig] =
    (
      ServerSettings.fromEnv,
      env("REGISTRATIONS_FILE").flatMap(path => file(Paths.get(path))).as[Registrations]
    ).parMapN(AppConfig.apply)
}
