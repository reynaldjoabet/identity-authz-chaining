package identitychaining.zio.client.service

import zio.test.{Spec, TestResult, ZIOSpecDefault, assertTrue}
import zio.{UIO, ZIO, ZLayer}

import identitychaining.client.config.ChainingClientConfig
import identitychaining.client.domain.{ChainingClientError, ClientCredentials, RemoteAuthorizationServer}
import identitychaining.core.domain.*
import identitychaining.core.domain.jwtgrant.AccessTokenResponse
import identitychaining.core.domain.oauth.ClientAuthMethod
import identitychaining.core.domain.tokenexchange.ExchangeTarget
import identitychaining.core.service.WellKnownService
import identitychaining.testkit.TestValues.*
import identitychaining.zio.core.service.OutgoingHttpService
import identitychaining.zio.testkit.ScriptedHttp
import identitychaining.zio.testkit.ScriptedHttp.Request

/** The client's own rules, with scripted answers. The whole flow against real ASes is in `it`. */
object ChainingClientServiceSpec extends ZIOSpecDefault {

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

  private type Result = Either[ChainingClientError, AccessTokenResponse]

  /** What B's AS's answer to an access token request with `credentials` becomes, and the one request sent. */
  private def requestAccessToken(
      credentials: ClientCredentials,
      answer: (Int, String) = (200, bearer)
  ): UIO[(Result, Request.Post)] =
    for {
      http   <- ScriptedHttp.make(answers = Map(bTokenEndpoint -> answer))
      result <- ChainingClientService(config.copy(domainBCredentials = Map(bIssuer -> credentials)), http)
        .requestAccessToken(asB, grant)
        .either
      sent <- http.posts
    } yield (result, sent.head)

  private def invalid(result: Result, expected: String): TestResult = {
    val reason = result.left.toOption.collect { case ChainingClientError.InvalidResponse(r) => r }
    assertTrue(reason.exists(_.contains(expected)))
  }

  private val chain = suite("chain")(
    test("picks the first AS it has credentials for, and passes the grant from A on to B") {
      for {
        http   <- ScriptedHttp.make(documents, answers)
        result <- ChainingClientService(config, http).chain(subjectToken, api, Some(scopes("read"))).either
        sent   <- http.posts
        (toA, toB) = (sent(0).form, sent(1).form)
      } yield assertTrue(
        result.isRight,
        sent.map(_.url) == List(aTokenEndpoint, bTokenEndpoint),
        toA.required("resource") == Right(bIssuer),
        toA.required("scope") == Right("read"),
        toB.required("assertion") == Right("a.b.c"),
        toB.required("resource") == Right(api),
        toB.required("scope") == Right("read")
      )
    },
    test("uses the static mapping without discovery (RFC 10092 section 2.2, second option)") {
      for {
        http   <- ScriptedHttp.make(answers = answers)
        result <- ChainingClientService(config.copy(staticAuthorizationServers = Map(api -> asB)), http)
          .chain(subjectToken, api)
          .either
        sent <- http.requests
      } yield assertTrue(result.isRight, sent.size == 2)
    },
    test("sends no token request when it has no credentials for any of the resource's ASes") {
      for {
        http   <- ScriptedHttp.make(documents, answers)
        result <- ChainingClientService(config.copy(domainBCredentials = Map.empty), http)
          .chain(subjectToken, api)
          .either
        sent <- http.posts
        reason = result.left.toOption.collect { case ChainingClientError.NotConfigured(r) => r }
      } yield assertTrue(reason.exists(_.contains("no credentials")), sent.isEmpty)
    },
    test("does not call B when A refuses the exchange") {
      val refused = answers.updated(aTokenEndpoint, (400, """{"error":"invalid_target"}"""))
      for {
        http   <- ScriptedHttp.make(documents, refused)
        result <- ChainingClientService(config, http).chain(subjectToken, api).either
        sent   <- http.posts
      } yield assertTrue(result.isLeft, sent.map(_.url) == List(aTokenEndpoint))
    }
  )

  private val credentials = suite("credentials")(
    test("client_secret_basic goes in Basic credentials, not in the form") {
      requestAccessToken(creds).map { (_, sent) =>
        assertTrue(
          sent.basic.exists(b => b.username == (clientId: String) && b.password == clientSecret.value),
          !sent.form.has("client_id"),
          !sent.form.has("client_secret")
        )
      }
    },
    test("a public client sends client_id only, an anonymous one nothing") {
      for {
        (_, public)    <- requestAccessToken(ClientCredentials.Public(clientId))
        (_, anonymous) <- requestAccessToken(ClientCredentials.Anonymous)
      } yield assertTrue(
        public.form.required("client_id") == Right(clientId),
        public.basic.isEmpty,
        !anonymous.form.has("client_id"),
        anonymous.basic.isEmpty
      )
    },
    test("private_key_jwt sends an assertion for the AS's issuer only (RFC 7523 section 3, RFC 10070)") {
      requestAccessToken(ClientCredentials.PrivateKeyJwt(clientId, signingKey(aKey))).map { (_, sent) =>
        val (header, claims) = claimsOf(sent.form.required("client_assertion").getOrElse(""))
        assertTrue(
          sent.basic.isEmpty,
          sent.form.required("client_assertion_type") == Right(ClientAuthMethod.JwtClientAssertionType),
          header.getType.getType == "client-authentication+jwt",
          claims.getIssuer == clientId,
          claims.getSubject == clientId,
          claims.getAudience.size == 1,
          claims.getAudience.get(0) == bIssuer,
          claims.getExpirationTime.getTime - claims.getIssueTime.getTime == 60000L,
          claims.getJWTID.nonEmpty
        )
      }
    }
  )

  private val responses = suite("responses")(
    test("a token_type other than Bearer is refused: this client cannot present it") {
      requestAccessToken(creds, (200, """{"access_token":"x.y.z","token_type":"DPoP","expires_in":300}"""))
        .map((result, _) => invalid(result, "only Bearer"))
    },
    test("an OAuth error keeps its code and HTTP status; any other error body is an invalid response") {
      for {
        (refused, _) <- requestAccessToken(creds, (401, """{"error":"invalid_client"}"""))
        (html, _)    <- requestAccessToken(creds, (502, "<html>"))
        error = refused.left.toOption.collect { case ChainingClientError.OAuth(e) => (e.status, e.error: String) }
      } yield assertTrue(error == Some((401, "invalid_client"))) && invalid(html, "502")
    },
    test("an unreachable AS is a transport error") {
      for {
        http   <- ScriptedHttp.make()
        result <- ChainingClientService(config, http)
          .exchange(subjectToken, TokenTypeId.AccessToken, ExchangeTarget.ByResource(bAsResource))
          .either
      } yield assertTrue(result.left.toOption.collect { case ChainingClientError.Transport(_) => () }.isDefined)
    }
  )

  private val layers = test("the layer wires the same client") {
    ZIO.serviceWithZIO[ChainingClientService](_.chain(subjectToken, api)).as(assertTrue(true))
  }.provide(
    ChainingClientService.layer,
    ZLayer.succeed(config),
    ZLayer(ScriptedHttp.make(documents, answers).map(http => http: OutgoingHttpService))
  )

  def spec: Spec[Any, Any] = suite("ChainingClientService")(chain, credentials, responses, layers)
}
