package identitychaining.zio.authorizationserver.config

import zio.Config

import identitychaining.authorizationserver.config.SigningKeySetting
import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey

/** What the authorization server needs to start, read from the same environment variables as the cats app.
  *
  * | Variable         | Default             | Meaning                                                    |
  * |:-----------------|:--------------------|:-----------------------------------------------------------|
  * | `HTTP_HOST`      | `0.0.0.0`           | address to listen on                                       |
  * | `HTTP_PORT`      | `8080`              | port to listen on                                          |
  * | `ISSUER`         | required            | this AS's issuer identifier, an https URL                  |
  * | `TOKEN_ENDPOINT` | `ISSUER` + `/token` | the token endpoint's public URL                            |
  * | `JWKS_URI`       | `ISSUER` + `/jwks`  | the public URL of this AS's JWK Set                        |
  * | `SIGNING_KEY`    | required            | this AS's private key, a JWK as JSON with a `kid` (secret) |
  *
  * The URLs are the public ones, behind TLS; the server itself listens on plain HTTP (see
  * [[identitychaining.zio.authorizationserver.wiring.HttpServer]]).
  */
final case class ServerSettings(
    host: String,
    port: Int,
    issuer: IssuerId,
    tokenEndpoint: HttpsUrl,
    jwksUri: HttpsUrl,
    signingKey: SigningKey
)

object ServerSettings {

  val config: Config[ServerSettings] =
    (
      checked("HTTP_HOST")(s => Either.cond(s.nonEmpty, s, "Should be a host name or address"))
        .withDefault("0.0.0.0") ++
        checked("HTTP_PORT")(port).withDefault(8080) ++
        checked("ISSUER")(IssuerId.either) ++
        checked("TOKEN_ENDPOINT")(HttpsUrl.either).optional ++
        checked("JWKS_URI")(HttpsUrl.either).optional ++
        checked("SIGNING_KEY")(SigningKeySetting.parse)
    ).mapOrFail { case (host, port, issuer, tokenEndpoint, jwksUri, key) =>
      val base = issuer.stripSuffix("/")
      for {
        token <- tokenEndpoint.fold(HttpsUrl.either(s"$base/token"))(Right(_)).left.map(invalid("TOKEN_ENDPOINT", _))
        jwks  <- jwksUri.fold(HttpsUrl.either(s"$base/jwks"))(Right(_)).left.map(invalid("JWKS_URI", _))
      } yield ServerSettings(host, port, issuer, token, jwks, key)
    }

  private def port(s: String): Either[String, Int] =
    s.toIntOption.filter(p => p >= 0 && p <= 65535).toRight("Should be a port number from 0 to 65535")

  /** Checks the value the way the domain type does. The error names the variable but never repeats the value: a setting
    * may hold a key.
    */
  private def checked[A](variable: String)(from: String => Either[String, A]): Config[A] =
    Config.string(variable).mapOrFail(from(_).left.map(invalid(variable, _)))

  private def invalid(variable: String, reason: String): Config.Error =
    Config.Error.InvalidData(zio.Chunk(variable), reason)
}
