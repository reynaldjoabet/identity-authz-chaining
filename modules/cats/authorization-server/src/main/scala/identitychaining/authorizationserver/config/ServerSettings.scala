package identitychaining.authorizationserver.config

import cats.syntax.all.*
import ciris.*
import com.comcast.ip4s.{Host, Port}

import identitychaining.authorizationserver.config.ConfigDecoders.given

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.core.http.OutgoingAddresses

/** What every authorization server app needs to start, read from environment variables.
  *
  * | Variable                 | Default             | Meaning                                                    |
  * |:-------------------------|:--------------------|:-----------------------------------------------------------|
  * | `HTTP_HOST`              | `0.0.0.0`           | address to listen on                                       |
  * | `HTTP_PORT`              | `8080`              | port to listen on                                          |
  * | `ISSUER`                 | required            | this AS's issuer identifier, an https URL                  |
  * | `TOKEN_ENDPOINT`         | `ISSUER` + `/token` | the token endpoint's public URL                            |
  * | `JWKS_URI`               | `ISSUER` + `/jwks`  | the public URL of this AS's JWK Set                        |
  * | `SIGNING_KEY`            | required            | this AS's private key, a JWK as JSON with a `kid` (secret) |
  * | `ENVIRONMENT`            | `production`        | `development` accepts the public keys of `deploy/local`    |
  * | `ALLOW_PRIVATE_NETWORKS` | `false`             | whether keys may be fetched from private networks          |
  * | `SHUTDOWN_DRAIN_SECONDS` | `5`                 | how long to answer after SIGTERM, with "ready" at 503      |
  * | `MAX_TOKEN_REQUESTS`     | `256`               | how many token requests run at once; one more gets 503     |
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
    signingKey: SigningKey,
    environment: Environment = Environment.Production,
    outgoingAddresses: OutgoingAddresses = OutgoingAddresses.PublicOnly,
    shutdownDrain: PositiveDuration = ShutdownDrainSetting.Default,
    maxTokenRequests: TokenRequestLimit = TokenRequestLimitSetting.Default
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
        env("SIGNING_KEY").redacted.as[SigningKey],
        env("ENVIRONMENT").default(Environment.Production.value).as[Environment],
        env("ALLOW_PRIVATE_NETWORKS").default("false").as[OutgoingAddresses],
        env("SHUTDOWN_DRAIN_SECONDS").default(ShutdownDrainSetting.Default.toSeconds.toString).as[PositiveDuration],
        env("MAX_TOKEN_REQUESTS").default(TokenRequestLimitSetting.Default.toString).as[TokenRequestLimit]
      ).parMapN((host, port, tokenEndpoint, jwksUri, key, environment, addresses, drain, limit) =>
        ServerSettings(host, port, issuer, tokenEndpoint, jwksUri, key, environment, addresses, drain, limit)
      )
    }
}
