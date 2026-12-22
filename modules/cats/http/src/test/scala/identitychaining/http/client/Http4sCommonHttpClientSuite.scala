package identitychaining.http.client

import cats.effect.{IO, Ref}
import cats.syntax.all.*
import munit.CatsEffectSuite
import org.http4s.client.Client
import org.http4s.dsl.io.*
import org.http4s.headers.Authorization
import org.http4s.{HttpApp, Response, Status, UrlForm}
import scala.concurrent.duration.*

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.BasicCredentials
import identitychaining.core.http.OutgoingAddresses
import identitychaining.http.server.BasicAuthorization
import identitychaining.testkit.TestValues.*

class Http4sCommonHttpClientSuite extends CatsEffectSuite {

  private val limit   = ByteLimit(16)
  private val timeout = PositiveDuration(5, SECONDS)

  private def answering(status: Status, body: String) =
    Http4sCommonHttpClient[IO](Client.fromHttpApp(HttpApp[IO](_ => IO.pure(Response[IO](status).withEntity(body)))))

  test("getJson returns a 200's body and fails on any other status") {
    for {
      ok       <- answering(Status.Ok, "{}").getJson(aJwksUri, limit, timeout)
      notFound <- answering(Status.NotFound, "{}").getJson(aJwksUri, limit, timeout)
    } yield {
      assertEquals(ok.map(String(_, "UTF-8")), Right("{}"))
      assert(notFound.left.exists(_.contains("404")), notFound)
    }
  }

  test("a body over the limit is a failure, one at the limit is not") {
    for {
      at   <- answering(Status.Ok, "x" * 16).getJson(aJwksUri, limit, timeout)
      over <- answering(Status.Ok, "x" * 17).getJson(aJwksUri, limit, timeout)
    } yield {
      assert(at.isRight, at)
      assert(over.left.exists(_.contains("too large")), over)
    }
  }

  test("a request that takes too long is a failure") {
    Http4sCommonHttpClient[IO](Client.fromHttpApp(HttpApp[IO](_ => IO.never)))
      .getJson(aJwksUri, limit, PositiveDuration(50, MILLISECONDS))
      .map(r => assert(r.left.exists(_.contains("timed out")), r))
  }

  test("postForm sends the form and Basic credentials the server side reads back, and returns any status") {
    // Characters that change if the parts are not form-urlencoded before Basic encoding (RFC 6749 section 2.3.1).
    val credentials = BasicCredentials("client:a", "p%ss wörd+")
    for {
      seen <- Ref.of[IO, Option[(UrlForm, Option[BasicCredentials])]](None)
      app = HttpApp[IO] { req =>
        for {
          form <- req.as[UrlForm]
          _    <- seen.set(Some((form, BasicAuthorization.credentials(req).toOption.flatten)))
          resp <- BadRequest("no")
        } yield resp
      }
      result <- Http4sCommonHttpClient[IO](Client.fromHttpApp(app))
        .postForm(aTokenEndpoint, List("scope" -> "a b"), Some(credentials), limit, timeout)
      got <- seen.get
    } yield {
      assertEquals(result.map((status, body) => (status, String(body, "UTF-8"))), Right((400, "no")))
      assertEquals(got.flatMap(_._1.getFirst("scope")), Some("a b"))
      assertEquals(got.flatMap(_._2), Some(credentials))
    }
  }

  test("without credentials there is no Authorization header") {
    val app = HttpApp[IO](req => Ok(req.headers.get[Authorization].isDefined.toString))
    Http4sCommonHttpClient[IO](Client.fromHttpApp(app))
      .postForm(aTokenEndpoint, Nil, None, limit, timeout)
      .map(r => assertEquals(r.map((_, body) => String(body, "UTF-8")), Right("false")))
  }

  test("over Ember, an unreachable host is a failure, not an exception") {
    Http4sCommonHttpClient
      .ember[IO](addresses = OutgoingAddresses.Unrestricted)
      .use(_.getJson(valid(HttpsUrl.either("https://127.0.0.1:1/")), limit, timeout))
      .map(r => assert(r.left.exists(_.contains("failed")), r))
  }

  test("over Ember, an address inside is refused before anything is sent, by name or by number") {
    Ref.of[IO, Int](0).flatMap { calls =>
      val server = Client.fromHttpApp(HttpApp[IO](_ => calls.update(_ + 1) *> Ok("{}")))
      val client =
        Http4sCommonHttpClient[IO](OutgoingAddressMiddleware(OutgoingAddresses.PrivateNetworksAllowed)(server))
      for {
        refused <- List("localhost", "127.0.0.1", "[::1]", "169.254.169.254")
          .traverse(host => client.getJson(valid(HttpsUrl.either(s"https://$host/")), limit, timeout))
        before  <- calls.get
        allowed <- client.getJson(valid(HttpsUrl.either("https://10.0.0.1/")), limit, timeout)
      } yield {
        refused.foreach(r => assert(r.left.exists(_.contains("loopback, link-local or reserved")), r))
        assertEquals(before, 0)
        assert(allowed.isRight, allowed)
      }
    }
  }

  test("the Ember client has the check unless told otherwise") {
    Http4sCommonHttpClient
      .ember[IO]()
      .use(_.getJson(valid(HttpsUrl.either("https://127.0.0.1:1/")), limit, timeout))
      .map(r => assert(r.left.exists(_.contains("loopback, link-local or reserved")), r))
  }
}
