package identitychaining.zio.client.service

import java.time.Instant
import zio.test.{Spec, TestAspect, TestClock, ZIOSpecDefault, assertNever, assertTrue}
import zio.{UIO, ZIO}

import identitychaining.client.config.ChainingClientConfig
import identitychaining.client.domain.{ChainingClientError, ClientCredentials, RemoteAuthorizationServer}
import identitychaining.core.domain.*
import identitychaining.core.domain.tokenexchange.ExchangeTarget
import identitychaining.testkit.DomainA.*
import identitychaining.testkit.TestValues.*
import identitychaining.zio.http.client.ZioHttpOutgoingHttpService
import identitychaining.zio.testkit.InMemoryNetwork

/** The client against both ASes and B's API, over the in-memory network: the whole flow of RFC 10092 section 2.1. */
object ChainingFlowSpec extends ZIOSpecDefault {

  private val creds  = ClientCredentials.SecretBasic(clientId, clientSecret)
  private val homeA  = RemoteAuthorizationServer(aIssuer, aTokenEndpoint)
  private val asB    = RemoteAuthorizationServer(bIssuer, bTokenEndpoint)
  private val config = ChainingClientConfig(homeA, creds, Map(bIssuer -> creds))

  private def client(config: ChainingClientConfig = config): UIO[ChainingClientService] =
    InMemoryNetwork.make.map(http => ChainingClientService(config, ZioHttpOutgoingHttpService(http)))

  /** The tokens are made with the system's time, so the test clock starts there. It then stands still, so no request
    * times out on a busy machine.
    */
  private val systemTime: UIO[Unit] = ZIO.succeed(Instant.now()).flatMap(TestClock.setTime(_))

  def spec: Spec[Any, Any] = suite("the whole flow")(
    test("chain: discover B's AS, exchange at A, access token request at B (RFC 10092 section 2.1)") {
      for {
        token <- client().flatMap(_.chain(accessToken(), InMemoryNetwork.api, Some(scopes("read"))))
        claims = claimsOf(token.accessToken.value)._2
      } yield assertTrue(
        (token.tokenType: String) == "Bearer",
        claims.getSubject == "a/johndoe@a.example",
        claims.getStringClaim("scope") == "read",
        claims.getAudience.get(0) == InMemoryNetwork.api
      )
    },
    test("chain uses the static mapping before discovery (section 2.2, second option)") {
      val unpublished = valid(HttpsUrl.either("https://unpublished.b.example/"))
      client(config.copy(staticAuthorizationServers = Map(unpublished -> asB)))
        .flatMap(_.chain(accessToken(), unpublished))
        .either
        .map(r => assertTrue(r.isRight))
    },
    test("the single steps: discovery, token exchange, access token request") {
      for {
        c       <- client()
        issuers <- c.discovery.authorizationServers(InMemoryNetwork.api)
        found   <- c.discovery.authorizationServer(bIssuer)
        grant   <- c.exchange(accessToken(), TokenTypeId.AccessToken, ExchangeTarget.ByResource(bAsResource))
        token   <- c.requestAccessToken(asB, grant.jwtAuthorizationGrant, resource = Some(bApi)).either
      } yield assertTrue(
        issuers == List(bIssuer),
        found == asB,
        grant.expiresIn == Some(60L),
        token.isRight
      )
    },
    test("an OAuth error comes back as one") {
      val wrong = ClientCredentials.SecretBasic(clientId, valid(ClientSecret.either("wrong")))
      client(config.copy(domainACredentials = wrong))
        .flatMap(_.exchange(accessToken(), TokenTypeId.AccessToken, ExchangeTarget.ByResource(bAsResource)))
        .flip
        .map {
          case ChainingClientError.OAuth(e) => assertTrue(e.status == 401, (e.error: String) == "invalid_client")
          case other                        => assertNever(other.toString)
        }
    }
  ) @@ TestAspect.before(systemTime)
}
