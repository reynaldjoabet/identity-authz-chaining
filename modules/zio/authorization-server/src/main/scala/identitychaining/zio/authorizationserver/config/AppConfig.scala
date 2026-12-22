package identitychaining.zio.authorizationserver.config

import zio.{Config, IO, ZIO}

import identitychaining.authorizationserver.config.Registrations

/** The configuration: the [[ServerSettings]] from environment variables, and `REGISTRATIONS_FILE`, the path of a JSON
  * file with the clients and the other domains (see [[identitychaining.authorizationserver.config.Registrations]]).
  */
final case class AppConfig(server: ServerSettings, registrations: Registrations)

object AppConfig {

  private val environment = ServerSettings.config ++ Config.string("REGISTRATIONS_FILE")

  /** From the current `ConfigProvider`, which reads the environment unless the application sets another. Fails with one
    * line that names every variable that is wrong, or what is wrong in the file.
    */
  val load: IO[String, AppConfig] =
    for {
      (server, path) <- ZIO.config(environment).mapError(describe(_).mkString("; "))
      json <- ZIO.readFile(path).mapError(e => s"REGISTRATIONS_FILE: cannot read $path (${e.getClass.getSimpleName})")
      registrations <- ZIO.fromEither(Registrations.parse(json)).mapError(e => s"REGISTRATIONS_FILE: $e")
    } yield AppConfig(server, registrations)

  private def describe(e: Config.Error): List[String] = e match {
    case Config.Error.And(left, right)          => describe(left) ++ describe(right)
    case Config.Error.Or(left, right)           => describe(left) ++ describe(right)
    case Config.Error.InvalidData(path, reason) => List(s"${path.mkString(".")}: $reason")
    case Config.Error.MissingData(path, _)      => List(s"${path.mkString(".")}: missing")
    case other                                  => List(other.getMessage)
  }
}
