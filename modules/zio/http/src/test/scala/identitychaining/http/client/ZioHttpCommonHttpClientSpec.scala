package identitychaining.http.client

import zio.http.{Body, Client, Headers, ClientSSLConfig, Request, Response, Status}
import zio.stream.ZStream
import zio.test.{Spec, TestAspect, TestClock, ZIOSpecDefault, assertTrue}
import zio.{Chunk, Layer, Promise, Ref, Task, UIO, ZIO, durationInt}

import java.io.IOException
import java.nio.channels.ClosedChannelException
import scala.concurrent.duration.{MILLISECONDS, SECONDS}

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.BasicCredentials
import identitychaining.core.http.OutgoingAddresses
import identitychaining.core.service.CommonHttpClient
import identitychaining.http.server.BasicAuthorization
import identitychaining.testkit.{HandlerClient, SelfSignedServer}
import identitychaining.testkit.TestValues.*

object ZioHttpCommonHttpClientSpec extends ZIOSpecDefault {

  private val limit   = ByteLimit(16)
  private val timeout = PositiveDuration(5, SECONDS)

  private def on(answer: Request => Task[Response]): CommonHttpClient =
    ZioHttpCommonHttpClient(HandlerClient(answer))

  private def answering(status: Status, body: String): CommonHttpClient =
    on(_ => ZIO.succeed(Response(status, body = Body.fromString(body))))

  private def get(http: CommonHttpClient): UIO[Either[String, String]] =
    http.getJson(aJwksUri, limit, timeout).map(String(_, "UTF-8")).either

  private val requests = suite("requests")(
    test("getJson returns a 200's body and fails on any other status") {
      for {
        ok       <- get(answering(Status.Ok, "{}"))
        notFound <- get(answering(Status.NotFound, "{}"))
      } yield assertTrue(ok == Right("{}"), notFound.left.exists(_.contains("404")))
    },
    test("a body over the limit is a failure, one at the limit is not") {
      for {
        at   <- get(answering(Status.Ok, "x" * 16))
        over <- get(answering(Status.Ok, "x" * 17))
      } yield assertTrue(at.isRight, over.left.exists(_.contains("too large")))
    },
    test("the rest of a body over the limit is not read") {
      for {
        read <- Ref.make(0)
        endless = ZStream.repeatZIOChunk(read.update(_ + 8).as(Chunk.fill(8)('x'.toByte)))
        over  <- get(on(_ => ZIO.succeed(Response(body = Body.fromStreamChunked(endless)))))
        bytes <- read.get
      } yield assertTrue(over.left.exists(_.contains("too large")), bytes <= 32)
    },
    test("a request that takes too long is a failure") {
      for {
        fiber  <- on(_ => ZIO.never).getJson(aJwksUri, limit, PositiveDuration(50, MILLISECONDS)).either.fork
        _      <- TestClock.adjust(50.millis)
        result <- fiber.join
      } yield assertTrue(result.left.exists(_.contains("timed out")))
    },
    test("the timeout does not wait for the client to clean up") {
      for {
        cleaned <- Promise.make[Nothing, Unit]
        slow = on(_ => ZIO.never.onInterrupt(cleaned.await))
        fiber  <- slow.getJson(aJwksUri, limit, PositiveDuration(50, MILLISECONDS)).either.fork
        _      <- TestClock.adjust(50.millis)
        result <- fiber.join
        _      <- cleaned.succeed(())
      } yield assertTrue(result.left.exists(_.contains("timed out")))
    },
    test("a GET is sent again when the connection was closed, but not forever, and not after another failure") {
      def tries(failure: Throwable, failures: Int) =
        for {
          sent <- Ref.make(0)
          http = on(_ => sent.updateAndGet(_ + 1).flatMap(n => ZIO.fail(failure).when(n <= failures).as(Response.ok)))
          result <- get(http)
          n      <- sent.get
        } yield (result.isRight, n)
      for {
        once    <- tries(ClosedChannelException(), 1)
        reset   <- tries(IOException("readAddress(..) failed: Connection reset by peer"), 2)
        always  <- tries(ClosedChannelException(), 100)
        another <- tries(IOException("No route to host"), 1)
      } yield assertTrue(once == (true, 2), reset == (true, 3), always == (false, 3), another == (false, 1))
    },
    test("a POST is never sent again: the server may have acted on it") {
      for {
        sent <- Ref.make(0)
        http = on(_ => sent.update(_ + 1) *> ZIO.fail(ClosedChannelException()))
        result <- http.postForm(aTokenEndpoint, Nil, None, limit, timeout).either
        n      <- sent.get
      } yield assertTrue(result.isLeft, n == 1)
    },
    test("postForm sends the form and Basic credentials the server side reads back, and returns any status") {
      // Characters that change if the parts are not form-urlencoded before Basic encoding (RFC 6749 section 2.3.1).
      val credentials = BasicCredentials("client:a", "p%ss wörd+")
      for {
        seen <- Ref.make(List.empty[(String, Option[BasicCredentials])])
        http = on { request =>
          for {
            form <- request.body.asString
            _    <- seen.update((form, BasicAuthorization.credentials(request).toOption.flatten) :: _)
          } yield Response(Status.BadRequest, body = Body.fromString("no"))
        }
        result <- http.postForm(aTokenEndpoint, List("scope" -> "a b&c"), Some(credentials), limit, timeout)
        got    <- seen.get
      } yield assertTrue(
        result._1 == 400,
        String(result._2, "UTF-8") == "no",
        got.map(_._1) == List("scope=a+b%26c"),
        got.flatMap(_._2).map(b => (b.username, b.password)) == List(("client:a", "p%ss wörd+"))
      )
    },
    test("without credentials there is no Authorization header") {
      for {
        seen <- Ref.make(Headers.empty)
        _    <- on(r => seen.set(r.headers).as(Response.ok)).postForm(aTokenEndpoint, Nil, None, limit, timeout)
        got  <- seen.get
      } yield assertTrue(
        got.get("Authorization").isEmpty,
        got.get("Content-Type").exists(_.contains("form-urlencoded"))
      )
    }
  )

  private def local(port: Int): HttpsUrl = valid(HttpsUrl.either(s"https://localhost:$port/"))

  /** Long enough for a busy machine: these tests are about certificates, not time. */
  private val patient = PositiveDuration(60, SECONDS)

  private def getOver(client: Layer[Throwable, Client], server: SelfSignedServer): Task[Either[String, String]] =
    ZIO
      .serviceWithZIO[CommonHttpClient](_.getJson(local(server.port), limit, patient).map(String(_, "UTF-8")).either)
      .provide(client, ZioHttpCommonHttpClient.layer)

  // Real connections, so real time.
  private val connections = suite("the verifying client")(
    test("an unreachable host is a failure, not an exception") {
      ZIO
        .serviceWithZIO[CommonHttpClient](_.getJson(local(1), limit, patient).either)
        .map(r => assertTrue(r.left.exists(_.contains("failed"))))
    }.provide(ZioHttpCommonHttpClient.live(OutgoingAddresses.Unrestricted)),
    test("refuses a certificate no trusted authority has signed, which zio-http's default client accepts") {
      ZIO.scoped {
        for {
          server   <- SelfSignedServer.start("localhost")
          refused  <- getOver(verifyingClient(addresses = OutgoingAddresses.Unrestricted), server)
          accepted <- getOver(Client.default, server)
        } yield assertTrue(refused.left.exists(_.contains("failed")), accepted == Right("{}"))
      }
    },
    test("accepts a certificate it is told to trust, but only for the host it names") {
      ZIO.scoped {
        for {
          right <- SelfSignedServer.start("localhost")
          wrong <- SelfSignedServer.start("other.example")
          trusting = (s: SelfSignedServer) =>
            verifyingClient(
              trust = ClientSSLConfig.FromCertBytes(s.certificate),
              addresses = OutgoingAddresses.Unrestricted
            )
          accepted <- getOver(trusting(right), right)
          refused  <- getOver(trusting(wrong), wrong)
        } yield assertTrue(accepted == Right("{}"), refused.left.exists(_.contains("failed")))
      }
    },
    test("one request opens one connection, not a whole pool") {
      ZIO.scoped {
        for {
          server <- SelfSignedServer.start("localhost")
          trusting = verifyingClient(
            trust = ClientSSLConfig.FromCertBytes(server.certificate),
            addresses = OutgoingAddresses.Unrestricted
          )
          answer <- getOver(trusting, server)
          opened <- server.connections
        } yield assertTrue(answer == Right("{}"), opened == 1)
      }
    },
    test("a connection the server closes instead of answering does not fail a GET") {
      ZIO.scoped {
        for {
          server <- SelfSignedServer.start("localhost", drop = _ == 2)
          trusting = verifyingClient(
            trust = ClientSSLConfig.FromCertBytes(server.certificate),
            addresses = OutgoingAddresses.Unrestricted
          )
          answers <- ZIO
            .serviceWithZIO[CommonHttpClient] { http =>
              ZIO.foreach(List(1, 2))(_ => http.getJson(local(server.port), limit, patient).either)
            }
            .provide(trusting, ZioHttpCommonHttpClient.layer)
        } yield assertTrue(answers.forall(_.isRight))
      }
    },
    test("does not connect to an address inside, by name or by number") {
      ZIO.scoped {
        for {
          server <- SelfSignedServer.start("localhost")
          trust = ClientSSLConfig.FromCertBytes(server.certificate)
          urls  = List("localhost", "127.0.0.1", "[::1]", "169.254.169.254")
            .map(host => valid(HttpsUrl.either(s"https://$host:${server.port}/")))
          answers <- ZIO
            .foreach(urls)(url => ZIO.serviceWithZIO[CommonHttpClient](_.getJson(url, limit, patient).either))
            .provide(
              verifyingClient(trust = trust, addresses = OutgoingAddresses.PrivateNetworksAllowed),
              ZioHttpCommonHttpClient.layer
            )
          opened <- server.connections
        } yield assertTrue(answers.forall(_.left.exists(_.contains("loopback, link-local or reserved"))), opened == 0)
      }
    }
  ) @@ TestAspect.withLiveClock

  def spec: Spec[Any, Any] = suite("ZioHttpCommonHttpClient")(requests, connections)
}
