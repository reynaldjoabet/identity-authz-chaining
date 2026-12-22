package identitychaining.zio.client.service

import zio.UIO
import zio.test.{Spec, TestResult, ZIOSpecDefault, assertTrue}

import identitychaining.client.domain.{ChainingClientError, RemoteAuthorizationServer}
import identitychaining.core.domain.*
import identitychaining.core.service.WellKnownService
import identitychaining.testkit.TestValues.*
import identitychaining.zio.testkit.ScriptedHttp

object DiscoveryServiceSpec extends ZIOSpecDefault {

  private val api         = valid(HttpsUrl.either("https://api.b.example/"))
  private val apiMetadata = valid(WellKnownService.protectedResource(api))
  private val bMetadata   = WellKnownService.authorizationServer(bIssuer)

  private def resourceMetadata(body: String): UIO[Either[ChainingClientError, List[IssuerId]]] =
    ScriptedHttp.make(Map(apiMetadata -> body)).flatMap(DiscoveryService(_).authorizationServers(api).either)

  private def issuerMetadata(body: String): UIO[Either[ChainingClientError, RemoteAuthorizationServer]] =
    ScriptedHttp.make(Map(bMetadata -> body)).flatMap(DiscoveryService(_).authorizationServer(bIssuer).either)

  private def invalid[A](result: Either[ChainingClientError, A], expected: String): TestResult = {
    val reason = result.left.toOption.collect { case ChainingClientError.InvalidResponse(r) => r }
    assertTrue(reason.exists(_.contains(expected)))
  }

  private val resources = suite("the ASes of a resource (RFC 9728)")(
    test("are listed in order") {
      resourceMetadata(s"""{"resource":"$api","authorization_servers":["$bIssuer","$aIssuer"]}""")
        .map(r => assertTrue(r == Right(List(bIssuer, aIssuer))))
    },
    test("may be none") {
      resourceMetadata(s"""{"resource":"$api"}""").map(r => assertTrue(r == Right(Nil)))
    },
    test("are not taken from another resource's metadata (section 3.3)") {
      resourceMetadata(s"""{"resource":"https://evil.example/","authorization_servers":["$bIssuer"]}""")
        .map(invalid(_, "metadata is for"))
    },
    test("must be issuer identifiers") {
      resourceMetadata(s"""{"resource":"$api","authorization_servers":["http://as.b.example"]}""")
        .map(invalid(_, "authorization server http://as.b.example"))
    },
    test("are not looked up for a resource with a query") {
      for {
        http   <- ScriptedHttp.make()
        result <- DiscoveryService(http)
          .authorizationServers(valid(HttpsUrl.either("https://api.b.example/?v=1")))
          .either
        sent <- http.requests
      } yield invalid(result, "query") && assertTrue(sent == Nil)
    }
  )

  private val servers = suite("an AS (RFC 8414)")(
    test("has a token endpoint") {
      issuerMetadata(s"""{"issuer":"$bIssuer","token_endpoint":"$bTokenEndpoint"}""")
        .map(r => assertTrue(r == Right(RemoteAuthorizationServer(bIssuer, bTokenEndpoint))))
    },
    test("is not taken from another issuer's metadata (section 3.3)") {
      issuerMetadata(s"""{"issuer":"$aIssuer","token_endpoint":"$bTokenEndpoint"}""")
        .map(invalid(_, "metadata issuer"))
    },
    test("without an https token endpoint is refused") {
      for {
        missing <- issuerMetadata(s"""{"issuer":"$bIssuer"}""")
        http    <- issuerMetadata(s"""{"issuer":"$bIssuer","token_endpoint":"http://as.b.example/token"}""")
      } yield invalid(missing, "no token_endpoint") && invalid(http, "token_endpoint http://as.b.example/token")
    },
    test("whose answer is not JSON is an invalid response, an unreachable one a transport error") {
      for {
        html <- issuerMetadata("<html>")
        http <- ScriptedHttp.make()
        down <- DiscoveryService(http).authorizationServer(bIssuer).either
      } yield invalid(html, "issuer metadata") &&
        assertTrue(down.left.toOption.collect { case ChainingClientError.Transport(_) => () }.isDefined)
    }
  )

  def spec: Spec[Any, Any] = suite("DiscoveryService")(resources, servers)
}
