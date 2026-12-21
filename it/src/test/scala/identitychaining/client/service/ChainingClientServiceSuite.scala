package identitychaining.client.service

import cats.data.Ior
import cats.effect.IO
import org.http4s.client.Client
import org.http4s.{HttpApp, MediaType, Response, Status}
import org.http4s.headers.`Content-Type`
import munit.CatsEffectSuite
import org.typelevel.log4cats.LoggerFactory
import org.typelevel.log4cats.testing.TestingLoggerFactory

import identitychaining.client.config.ChainingClientConfig
import identitychaining.client.domain.{ChainingClientError, ClientCredentials, RemoteAuthorizationServer}
import identitychaining.core.domain.*
import identitychaining.core.domain.jwtgrant.AccessTokenResponse
import identitychaining.testkit.DomainA.*
import identitychaining.testkit.InMemoryNetwork
import identitychaining.testkit.TestValues.*

/** The client against both ASes and B's API, over the in-memory network: the whole flow of RFC 10092 section 2.1. */
class ChainingClientServiceSuite extends CatsEffectSuite {

  private given LoggerFactory[IO] = TestingLoggerFactory.atomic[IO]()

  private val creds  = ClientCredentials.SecretBasic(clientId, clientSecret)
  private val homeA  = RemoteAuthorizationServer(aIssuer, aTokenEndpoint)
  private val asB    = RemoteAuthorizationServer(bIssuer, bTokenEndpoint)
  private val config = ChainingClientConfig(homeA, creds, Map(bIssuer -> creds))

  private def client(cfg: ChainingClientConfig = config) = InMemoryNetwork().map(new ChainingClientService[IO](cfg, _))

  private def accessTokenOf(
      result: Either[ChainingClientError, AccessTokenResponse]
  ): AccessTokenResponse =
    result.fold(e => fail(e.toString), identity)

  test("chain: discover B's AS, exchange at A, access token request at B (RFC 10092 section 2.1)") {
    client().flatMap(_.chain(accessToken(), InMemoryNetwork.api, Some(scopes("read")))).map { result =>
      val token = accessTokenOf(result)
      assertEquals(token.tokenType: String, "Bearer")
      val claims = claimsOf(token.accessToken.value)._2
      assertEquals(claims.getSubject, "a/johndoe@a.example")
      assertEquals(claims.getStringClaim("scope"), "read")
      assertEquals(claims.getAudience.get(0), InMemoryNetwork.api: String)
    }
  }

  test("chain uses the static mapping before discovery (section 2.2, second option)") {
    val unpublished = valid(HttpsUrl.either("https://unpublished.b.example/"))
    client(config.copy(staticAuthorizationServers = Map(unpublished -> asB)))
      .flatMap(_.chain(accessToken(), unpublished))
      .map(r => assert(r.isRight, r))
  }

  test("chain sends nothing to a domain B the client has no credentials for") {
    client(config.copy(domainBCredentials = Map.empty)).flatMap(_.chain(accessToken(), InMemoryNetwork.api)).map {
      case Left(ChainingClientError.NotConfigured(reason)) => assert(reason.contains("no credentials"), reason)
      case other                                           => fail(s"expected NotConfigured, got $other")
    }
  }

  test("the single steps: discovery, token exchange, access token request") {
    for {
      c       <- client()
      issuers <- c.discovery.authorizationServers(InMemoryNetwork.api)
      found   <- c.discovery.authorizationServer(bIssuer)
      grant   <- c.exchange(accessToken(), TokenTypeId.AccessToken, Ior.left(bAsResource))
      token   <- grant.fold(
        e => fail(e.toString),
        g => c.requestAccessToken(asB, g.jwtAuthorizationGrant, resource = Some(bApi))
      )
    } yield {
      assertEquals(issuers, Right(List(bIssuer)))
      assertEquals(found, Right(asB))
      assertEquals(grant.map(_.expiresIn), Right(Some(60L)))
      assert(token.isRight, token)
    }
  }

  test("a token_type other than Bearer from B's AS is refused: this client cannot present it") {
    val dpop  = """{"access_token":"x.y.z","token_type":"DPoP","expires_in":300}"""
    val fakeB = Client.fromHttpApp(HttpApp[IO] { _ =>
      IO.pure(Response[IO](Status.Ok).withEntity(dpop).withContentType(`Content-Type`(MediaType.application.json)))
    })
    new ChainingClientService[IO](config, fakeB).requestAccessToken(asB, Assertion.signed("a.b.c")).map {
      case Left(ChainingClientError.InvalidResponse(reason)) => assert(reason.contains("only Bearer"), reason)
      case other                                             => fail(s"expected an invalid response, got $other")
    }
  }

  test("an OAuth error comes back as one") {
    val wrong = ClientCredentials.SecretBasic(clientId, valid(ClientSecret.either("wrong")))
    client(config.copy(domainACredentials = wrong))
      .flatMap(_.exchange(accessToken(), TokenTypeId.AccessToken, Ior.left(bAsResource)))
      .map { res =>
        assertEquals(
          res.left.toOption.collect { case ChainingClientError.OAuth(e) => (e.status, e.error: String) },
          Some((401, "invalid_client"))
        )
      }
  }

  test("over Ember, an unreachable AS is a transport error, not an exception") {
    DiscoveryService.ember[IO].use { d =>
      d.authorizationServer(valid(IssuerId.either("https://127.0.0.1:1"))).map {
        case Left(ChainingClientError.Transport(_)) => ()
        case other                                  => fail(s"expected a transport error, got $other")
      }
    }
  }
}
