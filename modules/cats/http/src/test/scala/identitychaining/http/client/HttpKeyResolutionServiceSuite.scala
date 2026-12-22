package identitychaining.http.client

import cats.effect.{IO, Ref}
import com.nimbusds.jose.jwk.JWKSet
import munit.CatsEffectSuite
import org.http4s.client.Client
import org.http4s.dsl.io.*
import org.http4s.{HttpRoutes, Method, Uri}
import org.typelevel.log4cats.LoggerFactory
import org.typelevel.log4cats.testing.TestingLoggerFactory
import scala.concurrent.duration.*

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.core.inmemory.StaticKeyResolutionService
import identitychaining.testkit.TestValues.*

class HttpKeyResolutionServiceSuite extends CatsEffectSuite {

  private given CanEqual[Method, Method]     = CanEqual.derived
  private given CanEqual[Uri.Path, Uri.Path] = CanEqual.derived
  private given LoggerFactory[IO]            = TestingLoggerFactory.atomic[IO]()

  private val fromMetadata = KeySource.Remote(RemoteKeyLocation.FromMetadata(aIssuer))

  /** A's AS: RFC 8414 metadata (unless `oidcOnly`) and a JWK Set, counting the JWK Set fetches. */
  private def domainA(
      keys: Ref[IO, JWKSet],
      fetches: Ref[IO, Int],
      issuer: String = aIssuer,
      oidcOnly: Boolean = false
  ) = {
    val metadata = s"""{"issuer":"$issuer","jwks_uri":"$aJwksUri","token_endpoint":"$aTokenEndpoint"}"""
    Client.fromHttpApp[IO](
      HttpRoutes
        .of[IO] {
          case GET -> Root / ".well-known" / "oauth-authorization-server" / "auth" if !oidcOnly => Ok(metadata)
          case GET -> Root / "auth" / ".well-known" / "openid-configuration"                    => Ok(metadata)
          case GET -> Root / "auth" / "jwks" => fetches.update(_ + 1) *> keys.get.flatMap(k => Ok(k.toString))
        }
        .orNotFound
    )
  }

  private def kids(r: Either[String, VerificationKeys]): List[String] =
    r.toOption.toList.flatMap(k => (0 until k.getKeys.size).map(k.getKeys.get(_).getKeyID))

  test("keys come through metadata, and are cached") {
    for {
      keys    <- Ref.of[IO, JWKSet](jwks(aKey))
      fetches <- Ref.of[IO, Int](0)
      r       <- HttpKeyResolutionService.make[IO](domainA(keys, fetches))
      first   <- r.keysFor(fromMetadata)
      second  <- r.keysFor(fromMetadata)
      n       <- fetches.get
    } yield {
      assertEquals(kids(first), List("2813308004"))
      assertEquals(kids(second), List("2813308004"))
      assertEquals(n, 1)
    }
  }

  test("OIDC discovery is used when there is no RFC 8414 metadata") {
    for {
      keys    <- Ref.of[IO, JWKSet](jwks(aKey))
      fetches <- Ref.of[IO, Int](0)
      r       <- HttpKeyResolutionService.make[IO](domainA(keys, fetches, oidcOnly = true))
      got     <- r.keysFor(fromMetadata)
    } yield assertEquals(kids(got), List("2813308004"))
  }

  test("metadata for another issuer is refused (RFC 8414 section 3.3)") {
    for {
      keys    <- Ref.of[IO, JWKSet](jwks(aKey))
      fetches <- Ref.of[IO, Int](0)
      r       <- HttpKeyResolutionService.make[IO](domainA(keys, fetches, issuer = "https://evil.example"))
      got     <- r.keysFor(fromMetadata)
    } yield assert(got.left.exists(_.contains("differs")), got)
  }

  test("refresh picks up rotated keys, but not more often than minRefreshInterval") {
    val rotated = ecKey("2026-12")
    for {
      keys    <- Ref.of[IO, JWKSet](jwks(aKey))
      fetches <- Ref.of[IO, Int](0)
      eager   <- HttpKeyResolutionService
        .make[IO](domainA(keys, fetches), minRefreshInterval = NonNegativeDuration(0, SECONDS))
      throttled <- HttpKeyResolutionService.make[IO](domainA(keys, fetches))
      _         <- eager.keysFor(fromMetadata) *> throttled.keysFor(fromMetadata)
      _         <- keys.set(jwks(rotated))
      fresh     <- eager.refresh(fromMetadata)
      stale     <- throttled.refresh(fromMetadata)
    } yield {
      assertEquals(kids(fresh), List("2026-12"))
      assertEquals(kids(stale), List("2813308004"))
    }
  }

  test("when fetching fails, recent keys are still used") {
    for {
      keys    <- Ref.of[IO, JWKSet](jwks(aKey))
      fetches <- Ref.of[IO, Int](0)
      up      <- Ref.of[IO, Boolean](true)
      ok    = domainA(keys, fetches)
      flaky = Client[IO](req =>
        cats.effect.Resource
          .eval(up.get)
          .flatMap(u => if (u) ok.run(req) else cats.effect.Resource.eval(IO.raiseError(Exception("down"))))
      )
      r <- HttpKeyResolutionService
        .make[IO](flaky, ttl = NonNegativeDuration(0, SECONDS), minRefreshInterval = NonNegativeDuration(0, SECONDS))
      _     <- r.keysFor(fromMetadata)
      _     <- up.set(false)
      stale <- r.keysFor(fromMetadata)
      none  <- HttpKeyResolutionService.make[IO](flaky).flatMap(_.keysFor(fromMetadata))
    } yield {
      assertEquals(kids(stale), List("2813308004"))
      assert(none.left.exists(_.contains("down")), none)
    }
  }

  test("weak RSA keys are dropped from a fetched set") {
    val weak = new com.nimbusds.jose.jwk.RSAKey.Builder(
      java.security.KeyPairGenerator.getInstance("RSA").tap(_.initialize(1024)).generateKeyPair().getPublic match {
        case k: java.security.interfaces.RSAPublicKey => k
        case other                                    => fail(s"not RSA: $other")
      }
    ).keyID("weak").build()
    for {
      keys    <- Ref.of[IO, JWKSet](JWKSet(java.util.List.of(aKey.toPublicJWK, weak)))
      fetches <- Ref.of[IO, Int](0)
      got     <- HttpKeyResolutionService.make[IO](domainA(keys, fetches)).flatMap(_.keysFor(fromMetadata))
    } yield assertEquals(kids(got), List("2813308004"))
  }

  test("the static resolver refuses remote sources") {
    StaticKeyResolutionService[IO]().keysFor(fromMetadata).map(r => assert(r.isLeft))
  }

  extension [A](a: A) private def tap(f: A => Unit): A = { f(a); a }

  test("over Ember, a JWK Set that cannot be fetched is an error, not an exception") {
    HttpKeyResolutionService.ember[IO].use { r =>
      r.keysFor(KeySource.Remote(RemoteKeyLocation.JwksUrl(valid(HttpsUrl.either("https://127.0.0.1:1/jwks")))))
        .map(got => assert(got.isLeft, got))
    }
  }
}
