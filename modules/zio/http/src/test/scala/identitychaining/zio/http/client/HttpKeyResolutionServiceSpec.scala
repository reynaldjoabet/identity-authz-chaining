package identitychaining.zio.http.client

import com.nimbusds.jose.jwk.{JWK, JWKSet, RSAKey}
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPublicKey
import zio.test.{Spec, TestAspect, TestClock, ZIOSpecDefault, ZTestLogger, assertTrue}
import zio.{IO, LogLevel, Ref, UIO, ZIO, ZLayer, durationInt}

import scala.concurrent.duration.SECONDS

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.core.domain.oauth.BasicCredentials
import identitychaining.core.keyfetch.KeyFetchSettings
import identitychaining.core.service.WellKnownService
import identitychaining.testkit.TestValues.*
import identitychaining.zio.core.inmemory.StaticKeyResolutionService
import identitychaining.zio.core.service.{KeyResolutionService, OutgoingHttpService}

object HttpKeyResolutionServiceSpec extends ZIOSpecDefault {

  private val fromMetadata = KeySource.Remote(RemoteKeyLocation.FromMetadata(aIssuer))
  private val fromJwksUrl  = KeySource.Remote(RemoteKeyLocation.JwksUrl(aJwksUri))
  private val eager        = KeyFetchSettings(minRefreshInterval = NonNegativeDuration(0, SECONDS))

  /** A's AS: its metadata and JWK Set, with the number of times the JWK Set was fetched. */
  private final case class DomainA(
      documents: Ref[Map[HttpsUrl, String]],
      fetches: Ref[Int],
      http: OutgoingHttpService
  ) {
    def publish(keys: JWKSet): UIO[Unit] = documents.update(_.updated(aJwksUri, keys.toString))
    def goDown: UIO[Unit]                = documents.set(Map.empty)

    def resolver(settings: KeyFetchSettings = KeyFetchSettings.Default): UIO[KeyResolutionService] =
      HttpKeyResolutionService.make(settings).provide(ZLayer.succeed(http))
  }

  private def metadata(issuer: String = aIssuer): String =
    s"""{"issuer":"$issuer","jwks_uri":"$aJwksUri","token_endpoint":"$aTokenEndpoint"}"""

  private def domainA(
      keys: JWKSet = jwks(aKey),
      metadataAt: HttpsUrl = WellKnownService.authorizationServer(aIssuer),
      metadataBody: String = metadata(),
      beforeAnswer: UIO[Unit] = ZIO.unit
  ): UIO[DomainA] =
    for {
      documents <- Ref.make(Map(metadataAt -> metadataBody, aJwksUri -> keys.toString))
      fetches   <- Ref.make(0)
    } yield DomainA(
      documents,
      fetches,
      new OutgoingHttpService {
        def getJson(url: HttpsUrl, maxBodyBytes: ByteLimit, timeout: PositiveDuration): IO[String, Array[Byte]] =
          for {
            _    <- fetches.update(_ + 1).when((url: String) == (aJwksUri: String))
            _    <- beforeAnswer
            body <- documents.get.map(_.get(url)).someOrFail(s"GET $url failed: down")
          } yield body.getBytes("UTF-8")

        def postForm(
            url: HttpsUrl,
            form: List[(String, String)],
            basic: Option[BasicCredentials],
            maxBodyBytes: ByteLimit,
            timeout: PositiveDuration
        ): IO[String, (Int, Array[Byte])] = ZIO.fail("not used")
      }
    )

  private def kids(keys: VerificationKeys): List[String] =
    (0 until keys.getKeys.size).map(keys.getKeys.get(_).getKeyID).toList

  /** The level, annotations and text of each line this service logged. */
  private val logged: UIO[List[(LogLevel, Map[String, String], String)]] =
    ZTestLogger.logOutput.map(_.toList.map(l => (l.logLevel, l.annotations, l.message())).filter(_._2.nonEmpty))

  private val fetching = suite("fetching")(
    test("keys come through metadata, and are cached until the ttl is over") {
      for {
        a       <- domainA()
        r       <- a.resolver()
        first   <- r.keysFor(fromMetadata)
        _       <- TestClock.adjust(9.minutes)
        second  <- r.keysFor(fromMetadata)
        cached  <- a.fetches.get
        _       <- TestClock.adjust(1.minute)
        _       <- r.keysFor(fromMetadata)
        expired <- a.fetches.get
      } yield assertTrue(kids(first) == List("2813308004"), kids(second) == kids(first), cached == 1, expired == 2)
    },
    test("OIDC discovery is used when there is no RFC 8414 metadata") {
      for {
        a   <- domainA(metadataAt = WellKnownService.openIdConfiguration(aIssuer))
        got <- a.resolver().flatMap(_.keysFor(fromMetadata))
      } yield assertTrue(kids(got) == List("2813308004"))
    },
    test("metadata for another issuer is refused (RFC 8414 section 3.3)") {
      for {
        a   <- domainA(metadataBody = metadata("https://evil.example"))
        got <- a.resolver().flatMap(_.keysFor(fromMetadata)).either
      } yield assertTrue(got.left.exists(_.contains("differs")))
    },
    test("requests that arrive together share one fetch") {
      for {
        a     <- domainA(beforeAnswer = ZIO.sleep(1.second))
        r     <- a.resolver()
        fiber <- ZIO.foreachPar(List.fill(20)(()))(_ => r.keysFor(fromJwksUrl)).fork
        _     <- TestClock.adjust(1.second)
        all   <- fiber.join
        n     <- a.fetches.get
      } yield assertTrue(all.size == 20, n == 1)
    },
    test("a request that is interrupted while fetching does not block the next one") {
      for {
        a     <- domainA(beforeAnswer = ZIO.sleep(1.second))
        r     <- a.resolver()
        gone  <- r.keysFor(fromJwksUrl).fork
        _     <- a.fetches.get.repeatUntil(_ == 1)
        _     <- gone.interrupt
        fiber <- r.keysFor(fromJwksUrl).fork
        _     <- TestClock.adjust(1.second)
        got   <- fiber.join
      } yield assertTrue(kids(got) == List("2813308004"))
    }
  )

  private val refreshing = suite("refresh")(
    test("picks up rotated keys, but not more often than minRefreshInterval") {
      val rotated = ecKey("2026-12")
      for {
        a      <- domainA()
        r      <- a.resolver()
        _      <- r.keysFor(fromMetadata)
        _      <- a.publish(jwks(rotated))
        stale  <- r.refresh(fromMetadata)
        _      <- TestClock.adjust(30.seconds)
        fresh  <- r.refresh(fromMetadata)
        noWait <- a.resolver(eager)
        _      <- noWait.keysFor(fromMetadata)
        _      <- a.publish(jwks(aKey))
        atOnce <- noWait.refresh(fromMetadata)
      } yield assertTrue(
        kids(stale) == List("2813308004"),
        kids(fresh) == List("2026-12"),
        kids(atOnce) == List("2813308004")
      )
    }
  )

  private val failing = suite("when fetching fails")(
    test("recent keys are still used, up to maxStale, and each change is logged once per fetch") {
      for {
        a     <- domainA()
        r     <- a.resolver()
        _     <- r.keysFor(fromMetadata)
        _     <- a.goDown
        _     <- TestClock.adjust(10.minutes)
        stale <- r.keysFor(fromMetadata)
        _     <- r.keysFor(fromMetadata)
        once  <- logged
        _     <- TestClock.adjust(50.minutes)
        none  <- r.keysFor(fromMetadata).either
        lines <- logged
      } yield assertTrue(
        kids(stale) == List("2813308004"),
        none.left.exists(_.contains("down")),
        once.map((level, context, _) => (level.label, context)) == List(("WARN", Map("issuer" -> (aIssuer: String)))),
        lines.map(_._1.label) == List("WARN", "ERROR")
      )
    },
    test("the other party is not asked again for minRefreshInterval, and recovery is logged") {
      for {
        a         <- domainA()
        r         <- a.resolver()
        documents <- a.documents.get
        _         <- a.goDown
        first     <- r.keysFor(fromJwksUrl).either
        again     <- r.keysFor(fromJwksUrl).either
        n         <- a.fetches.get
        _         <- a.documents.set(documents)
        _         <- TestClock.adjust(30.seconds)
        back      <- r.keysFor(fromJwksUrl)
        lines     <- logged
      } yield assertTrue(
        first.isLeft,
        again.left.toOption == first.left.toOption,
        n == 1,
        kids(back) == List("2813308004"),
        lines.map((level, context, _) => (level.label, context)) ==
          List("ERROR", "INFO").map((_, Map("jwks_uri" -> (aJwksUri: String))))
      )
    }
  )

  private val weakKeys = test("weak RSA keys are dropped from a fetched set") {
    for {
      weak  <- ZIO.attempt(rsa1024("weak"))
      a     <- domainA(keys = JWKSet(java.util.List.of[JWK](aKey.toPublicJWK, weak)))
      got   <- a.resolver().flatMap(_.keysFor(fromMetadata))
      lines <- logged
    } yield assertTrue(kids(got) == List("2813308004"), lines.exists(_._3.contains("Ignored 1 RSA key")))
  }

  private def rsa1024(kid: String): JWK = {
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(1024)
    generator.generateKeyPair().getPublic match {
      case k: RSAPublicKey => RSAKey.Builder(k).keyID(kid).build()
      case other           => throw AssertionError(s"not RSA: $other")
    }
  }

  private val static = test("the static resolver refuses remote sources") {
    StaticKeyResolutionService.keysFor(fromMetadata).either.map(r => assertTrue(r.isLeft))
  }

  private val live = test("a JWK Set that cannot be fetched is an error, not an exception") {
    val unreachable = RemoteKeyLocation.JwksUrl(valid(HttpsUrl.either("https://127.0.0.1:1/jwks")))
    ZIO
      .serviceWithZIO[KeyResolutionService](_.keysFor(KeySource.Remote(unreachable)).either)
      .map(r => assertTrue(r.isLeft))
  }.provide(ZioHttpOutgoingHttpService.live, HttpKeyResolutionService.layer()) @@ TestAspect.withLiveClock

  def spec: Spec[Any, Any] =
    suite("HttpKeyResolutionService")(fetching, refreshing, failing, weakKeys, static, live)
}
