package identitychaining.authorizationserver.config

import cats.syntax.all.*
import ciris.*
import com.comcast.ip4s.{Host, Port}

import identitychaining.authorizationserver.config.ConfigDecoders.given

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey

/** What every authorization server app needs to start, read from environment variables.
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
  * [[identitychaining.authorizationserver.wiring.HttpServer]]).
  */
final case class ServerSettings(
    host: Host,
    port: Port,
    issuer: IssuerId,
    tokenEndpoint: HttpsUrl,
    jwksUri: HttpsUrl,
    signingKey: SigningKey
)

object ServerSettings {

  val fromEnv: ConfigValue[Effect, ServerSettings] =
    env("ISSUER").as[IssuerId].flatMap { issuer =>
      val base = issuer.stripSuffix("/")
      (
        env("HTTP_HOST").default("0.0.0.0").as[Host],
        env("HTTP_PORT").default("8080").as[Port],
        env("TOKEN_ENDPOINT").default(s"$base/token").as[HttpsUrl],
        env("JWKS_URI").default(s"$base/jwks").as[HttpsUrl],
        env("SIGNING_KEY").redacted.as[SigningKey]
      ).parMapN((host, port, tokenEndpoint, jwksUri, key) =>
        ServerSettings(host, port, issuer, tokenEndpoint, jwksUri, key)
      )
    }
}
