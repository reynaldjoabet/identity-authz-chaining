package identitychaining.client.service

import munit.CatsEffectSuite

import identitychaining.client.domain.{ChainingClientError, RemoteAuthorizationServer}
import identitychaining.core.domain.*
import identitychaining.core.service.WellKnownService
import identitychaining.testkit.ScriptedHttp
import identitychaining.testkit.TestValues.*

class DiscoveryServiceSuite extends CatsEffectSuite {

  private val api         = valid(HttpsUrl.either("https://api.b.example/"))
  private val apiMetadata = valid(WellKnownService.protectedResource(api))
  private val bMetadata   = WellKnownService.authorizationServer(bIssuer)

  private def resourceMetadata(body: String) =
    ScriptedHttp(Map(apiMetadata -> body)).flatMap(DiscoveryService(_).authorizationServers(api))

  private def issuerMetadata(body: String) =
    ScriptedHttp(Map(bMetadata -> body)).flatMap(DiscoveryService(_).authorizationServer(bIssuer))

  private def assertInvalid(result: Either[ChainingClientError, Any], expected: String): Unit =
    result match {
      case Left(ChainingClientError.InvalidResponse(reason)) => assert(reason.contains(expected), reason)
      case other                                             => fail(s"expected an invalid response, got $other")
    }

  test("the ASes a resource names, in order (RFC 9728 section 3)") {
    resourceMetadata(s"""{"resource":"$api","authorization_servers":["$bIssuer","$aIssuer"]}""")
      .map(assertEquals(_, Right(List(bIssuer, aIssuer))))
  }

  test("a resource may name no AS") {
    resourceMetadata(s"""{"resource":"$api"}""").map(assertEquals(_, Right(Nil)))
  }

  test("metadata for another resource is refused (RFC 9728 section 3.3)") {
    resourceMetadata(s"""{"resource":"https://evil.example/","authorization_servers":["$bIssuer"]}""")
      .map(assertInvalid(_, "metadata is for"))
  }

  test("an AS that is not an issuer identifier is refused") {
    resourceMetadata(s"""{"resource":"$api","authorization_servers":["http://as.b.example"]}""")
      .map(assertInvalid(_, "authorization server http://as.b.example"))
  }

  test("a resource with a query is refused, and nothing is fetched") {
    for {
      http   <- ScriptedHttp()
      result <- DiscoveryService(http).authorizationServers(valid(HttpsUrl.either("https://api.b.example/?v=1")))
      sent   <- http.requests
    } yield {
      assertInvalid(result, "query")
      assertEquals(sent, Nil)
    }
  }

  test("an AS's token endpoint (RFC 8414)") {
    issuerMetadata(s"""{"issuer":"$bIssuer","token_endpoint":"$bTokenEndpoint"}""")
      .map(assertEquals(_, Right(RemoteAuthorizationServer(bIssuer, bTokenEndpoint))))
  }

  test("metadata of another issuer is refused (RFC 8414 section 3.3)") {
    issuerMetadata(s"""{"issuer":"$aIssuer","token_endpoint":"$bTokenEndpoint"}""")
      .map(assertInvalid(_, "metadata issuer"))
  }

  test("a missing or non-https token endpoint is refused") {
    issuerMetadata(s"""{"issuer":"$bIssuer"}""").map(assertInvalid(_, "no token_endpoint")) *>
      issuerMetadata(s"""{"issuer":"$bIssuer","token_endpoint":"http://as.b.example/token"}""")
        .map(assertInvalid(_, "token_endpoint http://as.b.example/token"))
  }

  test("a body that is not JSON is an invalid response, an unreachable AS a transport error") {
    issuerMetadata("<html>").map(assertInvalid(_, "issuer metadata")) *>
      ScriptedHttp().flatMap(DiscoveryService(_).authorizationServer(bIssuer)).map {
        case Left(ChainingClientError.Transport(_)) => ()
        case other                                  => fail(s"expected a transport error, got $other")
      }
  }
}
