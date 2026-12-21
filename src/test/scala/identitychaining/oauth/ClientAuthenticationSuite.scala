package identitychaining.oauth

import cats.effect.IO
import cats.syntax.all.*
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}
import munit.CatsEffectSuite

import identitychaining.IdentityChaining
import identitychaining.keys.{KeyResolver, KeySource}
import identitychaining.model.*
import identitychaining.testkit.Fixtures.*

class ClientAuthenticationSuite extends CatsEffectSuite {

  private val jwtClient  = ClientId("client-jwt")
  private val jwtKey     = ecKey("client-jwt-1")
  private val postClient = ClientId("client-post")
  private val postSecret = valid(ClientSecret.either("Pc2Z7rH8kq1sV3x9mN4bW6"))

  private def authenticator(config: ClientAuthConfig = ClientAuthConfig(aIssuer, aTokenEndpoint)) =
    ReplayGuard.inMemory[IO].map { replay =>
      valid(
        RegisteredClients.of[IO](
          config,
          List(
            RegisteredClient(clientId, ClientCredential.Secret(clientSecret.hash)),
            RegisteredClient(postClient, ClientCredential.Secret(postSecret.hash, allowPost = true)),
            RegisteredClient(jwtClient, ClientCredential.PrivateKeyJwt(KeySource.Static(jwks(jwtKey))))
          ),
          KeyResolver.static[IO],
          replay
        )
      )
    }

  private def assertion(
      aud: String = aIssuer,
      iss: String = jwtClient,
      sub: String = jwtClient,
      typ: Option[String] = Some("client-authentication+jwt"),
      jti: String = UUID.randomUUID().toString
  ): String = {
    val now = Instant.now()
    sign(
      jwtKey,
      typ,
      new JWTClaimsSet.Builder()
        .issuer(iss)
        .subject(sub)
        .audience(aud)
        .issueTime(Date.from(now))
        .expirationTime(Date.from(now.plusSeconds(60)))
        .jwtID(jti)
        .build()
    )
  }

  private def jwtForm(a: String, extra: (String, String)*): Form =
    Form.of(
      (List("client_assertion_type" -> IdentityChaining.JwtClientAssertionType, "client_assertion" -> a) ++ extra)*
    )

  test("client_secret_basic") {
    authenticator().flatMap { auth =>
      (
        auth.authenticate(basic, Form.of()),
        auth.authenticate(Some(BasicCredentials(clientId, "wrong")), Form.of()),
        auth.authenticate(Some(BasicCredentials("nobody", clientSecret.value)), Form.of()),
        auth.authenticate(basic, Form.of("client_id" -> "someone-else"))
      ).tupled.map { case (ok, wrong, unknown, mismatch) =>
        assertEquals(ok, Right(Some(AuthenticatedClient(clientId, ClientAuthMethod.SecretBasic))))
        // The same answer whether or not the client exists.
        assertEquals(wrong.leftMap(_.description), unknown.leftMap(_.description))
        assert(wrong.left.exists(e => e.status == 401 && e.basicChallenge))
        assert(mismatch.left.exists(_.error == OAuthErrorCode.InvalidRequest))
      }
    }
  }

  test("client_secret_post only where allowed") {
    authenticator().flatMap { auth =>
      (
        auth.authenticate(None, Form.of("client_id" -> postClient, "client_secret" -> postSecret.value)),
        auth.authenticate(None, Form.of("client_id" -> clientId, "client_secret" -> clientSecret.value))
      ).tupled.map { case (allowed, refused) =>
        assertEquals(allowed.map(_.map(_.method)), Right(Some(ClientAuthMethod.SecretPost)))
        assert(refused.left.exists(_.error == OAuthErrorCode.InvalidClient))
      }
    }
  }

  test("no credentials is not an error here; two methods are (RFC 6749 section 2.3)") {
    authenticator().flatMap { auth =>
      (
        auth.authenticate(None, Form.of("client_id" -> clientId)),
        auth.authenticate(basic, Form.of("client_secret" -> clientSecret.value))
      ).tupled.map { case (none, two) =>
        assertEquals(none, Right(None))
        assert(two.left.exists(_.error == OAuthErrorCode.InvalidRequest))
      }
    }
  }

  test("private_key_jwt with aud = issuer (RFC 10070), once per jti") {
    val a = assertion()
    authenticator().flatMap { auth =>
      (auth.authenticate(None, jwtForm(a)), auth.authenticate(None, jwtForm(a))).tupled.map { case (ok, again) =>
        assertEquals(ok, Right(Some(AuthenticatedClient(jwtClient, ClientAuthMethod.PrivateKeyJwt))))
        assert(again.left.exists(_.error == OAuthErrorCode.InvalidClient))
      }
    }
  }

  test("private_key_jwt accepts no typ or JWT, as older clients send") {
    authenticator().flatMap { auth =>
      List(None, Some("JWT")).traverse(t => auth.authenticate(None, jwtForm(assertion(typ = t)))).map {
        _.foreach(r => assert(r.exists(_.isDefined), r))
      }
    }
  }

  test("private_key_jwt refuses bad assertions") {
    val bad = List(
      assertion(aud = aTokenEndpoint),
      assertion(sub = "someone"),
      assertion(iss = clientId, sub = clientId),
      assertion(typ = Some("at+jwt"))
    )
    authenticator().flatMap { auth =>
      (
        bad.traverse(a => auth.authenticate(None, jwtForm(a))),
        auth.authenticate(None, jwtForm(assertion(), "client_id" -> "x"))
      ).tupled
        .map { case (refused, mismatch) =>
          refused.foreach(r => assert(r.left.exists(_.error == OAuthErrorCode.InvalidClient), r))
          assert(mismatch.left.exists(_.error == OAuthErrorCode.InvalidRequest))
        }
    }
  }

  test("the token endpoint as aud, if configured") {
    authenticator(ClientAuthConfig(aIssuer, aTokenEndpoint, acceptTokenEndpointAudience = true))
      .flatMap(_.authenticate(None, jwtForm(assertion(aud = aTokenEndpoint))))
      .map(r => assert(r.exists(_.isDefined), r))
  }

  test("methods lists what registered clients use") {
    authenticator().map { auth =>
      assertEquals(
        auth.methods,
        List(ClientAuthMethod.SecretBasic, ClientAuthMethod.SecretPost, ClientAuthMethod.PrivateKeyJwt)
      )
    }
  }

  test("a client id registered twice is refused") {
    ReplayGuard.inMemory[IO].map { replay =>
      val c = RegisteredClient(clientId, ClientCredential.Secret(clientSecret.hash))
      assert(
        RegisteredClients
          .of[IO](ClientAuthConfig(aIssuer, aTokenEndpoint), List(c, c), KeyResolver.static[IO], replay)
          .isLeft
      )
    }
  }

  test("ReplayGuard forgets a jti once it would be refused as expired") {
    val now = Instant.now()
    val jti = JwtId("j-1")
    ReplayGuard.inMemory[IO].flatMap { g =>
      (
        g.firstUse("a", jti, now.plusSeconds(10), now),
        g.firstUse("a", jti, now.plusSeconds(10), now),
        g.firstUse("b", jti, now.plusSeconds(10), now),
        g.firstUse("a", jti, now.plusSeconds(30), now.plusSeconds(11))
      ).tupled.map(r => assertEquals(r, (true, false, true, true)))
    }
  }
}
