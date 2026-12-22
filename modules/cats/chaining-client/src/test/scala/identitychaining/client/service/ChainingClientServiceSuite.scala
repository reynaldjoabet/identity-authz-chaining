package identitychaining.client.service

import munit.CatsEffectSuite

import identitychaining.client.config.ChainingClientConfig
import identitychaining.client.domain.{ChainingClientError, ClientCredentials, RemoteAuthorizationServer}
import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.{BasicCredentials, ClientAuthMethod, TokenRequestForm}
import identitychaining.core.domain.tokenexchange.ExchangeTarget
import identitychaining.core.service.WellKnownService
import identitychaining.testkit.ScriptedHttp
import identitychaining.testkit.ScriptedHttp.Request
import identitychaining.testkit.TestValues.*

/** The client's own rules, with scripted answers. The whole flow against real ASes is in `it`. */
class ChainingClientServiceSuite extends CatsEffectSuite {

  private val api          = valid(HttpsUrl.either("https://api.b.example/"))
  private val asA          = RemoteAuthorizationServer(aIssuer, aTokenEndpoint)
  private val asB          = RemoteAuthorizationServer(bIssuer, bTokenEndpoint)
  private val creds        = ClientCredentials.SecretBasic(clientId, clientSecret)
  private val config       = ChainingClientConfig(asA, creds, Map(bIssuer -> creds))
  private val subjectToken = valid(SubjectToken.either("subject.token.a"))
  private val grant        = Assertion.signed("a.b.c")

  private val exchanged =
    """{"access_token":"a.b.c","issued_token_type":"urn:ietf:params:oauth:token-type:jwt","token_type":"N_A","expires_in":60}"""
  private val bearer = """{"access_token":"x.y.z","token_type":"Bearer","expires_in":300}"""

  private val documents = Map(
    valid(WellKnownService.protectedResource(api)) ->
      s"""{"resource":"$api","authorization_servers":["https://as.unknown.example","$bIssuer"]}""",
    WellKnownService.authorizationServer(bIssuer) -> s"""{"issuer":"$bIssuer","token_endpoint":"$bTokenEndpoint"}"""
  )
  private val answers = Map(aTokenEndpoint -> (200, exchanged), bTokenEndpoint -> (200, bearer))

  private def posts(requests: List[Request]): List[(HttpsUrl, TokenRequestForm, Option[BasicCredentials])] =
    requests.collect { case Request.Post(url, form, basic) => (url, form, basic) }

  /** B's AS's answer to an access token request with `credentials`, and the one request sent. */
  private def requestAccessToken(credentials: ClientCredentials, answer: (Int, String) = (200, bearer)) =
    for {
      http   <- ScriptedHttp(answers = Map(bTokenEndpoint -> answer))
      result <- ChainingClientService(config.copy(domainBCredentials = Map(bIssuer -> credentials)), http)
        .requestAccessToken(asB, grant)
      sent <- http.requests.map(posts)
    } yield {
      assertEquals(sent.map(_._1), List(bTokenEndpoint))
      (result, sent.head._2, sent.head._3)
    }

  private def assertInvalid(result: Either[ChainingClientError, Any], expected: String): Unit =
    result match {
      case Left(ChainingClientError.InvalidResponse(reason)) => assert(reason.contains(expected), reason)
      case other                                             => fail(s"expected an invalid response, got $other")
    }

  test("chain picks the first AS it has credentials for, and passes the grant from A on to B") {
    for {
      http   <- ScriptedHttp(documents, answers)
      result <- ChainingClientService(config, http).chain(subjectToken, api, Some(scopes("read")))
      sent   <- http.requests.map(posts)
    } yield {
      assert(result.isRight, result)
      assertEquals(sent.map(_._1), List(aTokenEndpoint, bTokenEndpoint))
      val (toA, toB) = (sent(0)._2, sent(1)._2)
      assertEquals(toA.required("resource"), Right(bIssuer: String))
      assertEquals(toA.required("scope"), Right("read"))
      assertEquals(toB.required("assertion"), Right("a.b.c"))
      assertEquals(toB.required("resource"), Right(api: String))
      assertEquals(toB.required("scope"), Right("read"))
    }
  }

  test("chain uses the static mapping without discovery (RFC 10092 section 2.2, second option)") {
    for {
      http   <- ScriptedHttp(answers = answers)
      result <- ChainingClientService(config.copy(staticAuthorizationServers = Map(api -> asB)), http)
        .chain(subjectToken, api)
      sent <- http.requests
    } yield {
      assert(result.isRight, result)
      assertEquals(sent.collect { case Request.Get(url) => url }, Nil)
    }
  }

  test("chain sends no token request when it has no credentials for any of the resource's ASes") {
    for {
      http   <- ScriptedHttp(documents, answers)
      result <- ChainingClientService(config.copy(domainBCredentials = Map.empty), http).chain(subjectToken, api)
      sent   <- http.requests.map(posts)
    } yield {
      result match {
        case Left(ChainingClientError.NotConfigured(reason)) => assert(reason.contains("no credentials"), reason)
        case other                                           => fail(s"expected NotConfigured, got $other")
      }
      assertEquals(sent.size, 0)
    }
  }

  test("chain does not call B when A refuses the exchange") {
    val refused = answers.updated(aTokenEndpoint, (400, """{"error":"invalid_target"}"""))
    for {
      http   <- ScriptedHttp(documents, refused)
      result <- ChainingClientService(config, http).chain(subjectToken, api)
      sent   <- http.requests.map(posts)
    } yield {
      assert(result.isLeft, result)
      assertEquals(sent.map(_._1), List(aTokenEndpoint))
    }
  }

  test("client_secret_basic goes in Basic credentials, not in the form") {
    requestAccessToken(creds).map { (_, form, basic) =>
      assertEquals(basic, Some(BasicCredentials(clientId, clientSecret.value)))
      assert(!form.has("client_id") && !form.has("client_secret"), form)
    }
  }

  test("a public client sends client_id only, an anonymous one nothing") {
    requestAccessToken(ClientCredentials.Public(clientId)).map { (_, form, basic) =>
      assertEquals(form.required("client_id"), Right(clientId: String))
      assertEquals(basic, None)
    } *> requestAccessToken(ClientCredentials.Anonymous).map { (_, form, basic) =>
      assert(!form.has("client_id"), form)
      assertEquals(basic, None)
    }
  }

  test("private_key_jwt sends an assertion for the AS's issuer only (RFC 7523 section 3, RFC 10070)") {
    requestAccessToken(ClientCredentials.PrivateKeyJwt(clientId, signingKey(aKey))).map { (_, form, basic) =>
      assertEquals(basic, None)
      assertEquals(form.required("client_assertion_type"), Right(ClientAuthMethod.JwtClientAssertionType))
      val (header, claims) = claimsOf(form.required("client_assertion").fold(e => fail(e.toString), identity))
      assertEquals(header.getType.getType, "client-authentication+jwt")
      assertEquals(claims.getIssuer, clientId: String)
      assertEquals(claims.getSubject, clientId: String)
      assertEquals(claims.getAudience.size, 1)
      assertEquals(claims.getAudience.get(0), bIssuer: String)
      assertEquals(claims.getExpirationTime.getTime - claims.getIssueTime.getTime, 60000L)
      assert(claims.getJWTID.nonEmpty)
    }
  }

  test("a token_type other than Bearer from B's AS is refused: this client cannot present it") {
    requestAccessToken(creds, (200, """{"access_token":"x.y.z","token_type":"DPoP","expires_in":300}"""))
      .map((result, _, _) => assertInvalid(result, "only Bearer"))
  }

  test("an OAuth error keeps its code and HTTP status; any other error body is an invalid response") {
    requestAccessToken(creds, (401, """{"error":"invalid_client"}""")).map { (result, _, _) =>
      assertEquals(
        result.left.toOption.collect { case ChainingClientError.OAuth(e) => (e.status, e.error: String) },
        Some((401, "invalid_client"))
      )
    } *> requestAccessToken(creds, (502, "<html>")).map((result, _, _) => assertInvalid(result, "502"))
  }

  test("an unreachable AS is a transport error") {
    ScriptedHttp()
      .flatMap(
        ChainingClientService(config, _)
          .exchange(subjectToken, TokenTypeId.AccessToken, ExchangeTarget.ByResource(bAsResource))
      )
      .map {
        case Left(ChainingClientError.Transport(_)) => ()
        case other                                  => fail(s"expected a transport error, got $other")
      }
  }
}
