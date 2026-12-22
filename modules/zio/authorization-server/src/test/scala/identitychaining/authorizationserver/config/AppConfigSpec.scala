package identitychaining.authorizationserver.config

import java.nio.file.Files
import zio.test.{Spec, ZIOSpecDefault, assertTrue}
import zio.{ConfigProvider, UIO, ZIO}

import identitychaining.core.http.OutgoingAddresses
import identitychaining.testkit.TestValues.*

object AppConfigSpec extends ZIOSpecDefault {

  private val required = Map("ISSUER" -> (aIssuer: String), "SIGNING_KEY" -> aKey.toJSONString)

  private def server(variables: Map[String, String]): UIO[Either[String, ServerSettings]] =
    ConfigProvider.fromMap(variables).load(ServerSettings.config).mapError(_.toString).either

  /** Loads everything, with a registrations file that holds `registrations`. */
  private def load(
      variables: Map[String, String],
      registrations: String
  ): ZIO[Any, Throwable, Either[String, AppConfig]] =
    ZIO.scoped {
      ZIO
        .acquireRelease(ZIO.attemptBlocking(Files.createTempFile("registrations", ".json")))(f =>
          ZIO.attemptBlocking(Files.delete(f)).orDie
        )
        .flatMap { file =>
          ZIO.writeFile(file, registrations) *>
            AppConfig.load
              .withConfigProvider(ConfigProvider.fromMap(variables + ("REGISTRATIONS_FILE" -> file.toString)))
              .either
        }
    }

  def spec: Spec[Any, Any] = suite("AppConfig")(
    test("the endpoints default to paths under the issuer") {
      server(required).map { r =>
        assertTrue(
          r.exists(s => s.host == "0.0.0.0" && s.port == 8080),
          r.exists(s => (s.tokenEndpoint: String) == s"$aIssuer/token" && (s.jwksUri: String) == s"$aIssuer/jwks"),
          r.exists(_.signingKey.keyId == aKey.getKeyID),
          r.exists(_.environment == Environment.Production),
          r.exists(_.outgoingAddresses == OutgoingAddresses.PublicOnly),
          r.exists(_.shutdownDrain.toSeconds == 5),
          r.exists(s => (s.maxTokenRequests: Int) == 256)
        )
      }
    },
    test("every setting can be given") {
      val all = Map(
        "HTTP_HOST"              -> "127.0.0.1",
        "HTTP_PORT"              -> "0",
        "TOKEN_ENDPOINT"         -> (bTokenEndpoint: String),
        "JWKS_URI"               -> (bJwksUri: String),
        "ENVIRONMENT"            -> "development",
        "ALLOW_PRIVATE_NETWORKS" -> "true",
        "SHUTDOWN_DRAIN_SECONDS" -> "12",
        "MAX_TOKEN_REQUESTS"     -> "7"
      )
      server(required ++ all).map { r =>
        assertTrue(
          r.exists(s => s.host == "127.0.0.1" && s.port == 0),
          r.exists(s => (s.tokenEndpoint: String) == (bTokenEndpoint: String)),
          r.exists(s => (s.jwksUri: String) == (bJwksUri: String)),
          r.exists(_.environment == Environment.Development),
          r.exists(_.outgoingAddresses == OutgoingAddresses.PrivateNetworksAllowed),
          r.exists(_.shutdownDrain.toSeconds == 12),
          r.exists(s => (s.maxTokenRequests: Int) == 7)
        )
      }
    },
    test("every problem is named in one line, without repeating a key") {
      val publicOnly = aKey.toPublicJWK.toJSONString
      load(Map("ISSUER" -> "http://as.a.example", "HTTP_PORT" -> "70000", "SIGNING_KEY" -> publicOnly), "{}").map { r =>
        val error = r.left.getOrElse("")
        assertTrue(
          List("ISSUER: ", "HTTP_PORT: ", "SIGNING_KEY: ").forall(error.contains),
          error.split("SIGNING_KEY").length == 2,
          !error.contains(aKey.getX.toString),
          !error.contains("\n")
        )
      }
    },
    test("a mistyped setting stops the server rather than falling back to its default") {
      val mistyped =
        Map("ENVIRONMENT" -> "prod", "ALLOW_PRIVATE_NETWORKS" -> "no", "SHUTDOWN_DRAIN_SECONDS" -> "5s")
      load(required ++ mistyped, "{}").map(r =>
        assertTrue(mistyped.keys.forall(name => r.left.exists(_.contains(s"$name: Should be "))))
      )
    },
    test("a variable that is not set is named") {
      load(Map.empty, "{}").map(r =>
        assertTrue(r.left.exists(e => e.contains("ISSUER: missing") && e.contains("SIGNING_KEY: missing")))
      )
    },
    test("a registrations file that is missing or cannot be used is named") {
      for {
        bad     <- load(required, "{")
        missing <- AppConfig.load
          .withConfigProvider(
            ConfigProvider.fromMap(required + ("REGISTRATIONS_FILE" -> "/nowhere/registrations.json"))
          )
          .either
      } yield assertTrue(
        bad.left.exists(_.startsWith("REGISTRATIONS_FILE: ")),
        missing.left.exists(_.contains("cannot read /nowhere/registrations.json"))
      )
    }
  )
}
