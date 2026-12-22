package identitychaining.authorizationserver.config

import zio.Config

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.core.http.OutgoingAddresses

/** What the authorization server needs to start, read from the same environment variables as the cats app.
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
    host: String,
    port: Int,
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

  val config: Config[ServerSettings] =
    (
      checked("HTTP_HOST")(s => Either.cond(s.nonEmpty, s, "Should be a host name or address"))
        .withDefault("0.0.0.0") ++
        checked("HTTP_PORT")(port).withDefault(8080) ++
        checked("ISSUER")(IssuerId.either) ++
        checked("TOKEN_ENDPOINT")(HttpsUrl.either).optional ++
        checked("JWKS_URI")(HttpsUrl.either).optional ++
        checked("SIGNING_KEY")(SigningKeySetting.parse) ++
        checked("ENVIRONMENT")(Environment.parse).withDefault(Environment.Production) ++
        checked("ALLOW_PRIVATE_NETWORKS")(OutgoingAddressesSetting.parse).withDefault(OutgoingAddresses.PublicOnly) ++
        checked("SHUTDOWN_DRAIN_SECONDS")(ShutdownDrainSetting.parse).withDefault(ShutdownDrainSetting.Default) ++
        checked("MAX_TOKEN_REQUESTS")(TokenRequestLimitSetting.parse).withDefault(TokenRequestLimitSetting.Default)
    ).mapOrFail { case (host, port, issuer, tokenEndpoint, jwksUri, key, environment, addresses, drain, limit) =>
      val base = issuer.stripSuffix("/")
      for {
        token <- tokenEndpoint.fold(HttpsUrl.either(s"$base/token"))(Right(_)).left.map(invalid("TOKEN_ENDPOINT", _))
        jwks  <- jwksUri.fold(HttpsUrl.either(s"$base/jwks"))(Right(_)).left.map(invalid("JWKS_URI", _))
      } yield ServerSettings(host, port, issuer, token, jwks, key, environment, addresses, drain, limit)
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
