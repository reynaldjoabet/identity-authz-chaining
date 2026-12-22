package identitychaining.clientauth.service

import cats.effect.IO
import cats.syntax.all.*
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}
import munit.CatsEffectSuite

import identitychaining.clientauth.config.ClientAuthenticationConfig
import identitychaining.clientauth.domain.{AuthenticatedClient, RegisteredClient, RegisteredCredential}
import identitychaining.clientauth.persistence.InMemoryClientRepository
import identitychaining.core.domain.*
import identitychaining.core.domain.keys.KeySource
import identitychaining.core.domain.oauth.{BasicCredentials, ClientAuthMethod, OAuthErrorCode, TokenRequestForm}
import identitychaining.core.inmemory.{InMemoryReplayProtectionService, StaticKeyResolutionService}
import identitychaining.testkit.TestValues.*

class RegisteredClientAuthenticationServiceSuite extends CatsEffectSuite {

  private val jwtClient  = ClientId("client-jwt")
  private val jwtKey     = ecKey("client-jwt-1")
  private val postClient = ClientId("client-post")
  private val postSecret = valid(ClientSecret.either("Pc2Z7rH8kq1sV3x9mN4bW6"))

  private def authenticator(config: ClientAuthenticationConfig = ClientAuthenticationConfig(aIssuer, aTokenEndpoint)) =
    InMemoryReplayProtectionService.make[IO].map { replay =>
      val repository = valid(
        InMemoryClientRepository[IO](
          List(
            RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash)),
            RegisteredClient(postClient, RegisteredCredential.Secret(postSecret.hash, allowPost = true)),
            RegisteredClient(jwtClient, RegisteredCredential.PrivateKeyJwt(KeySource.Static(jwks(jwtKey))))
          )
        )
      )
      RegisteredClientAuthenticationService[IO](config, repository, StaticKeyResolutionService[IO](), replay)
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
      JWTClaimsSet
        .Builder()
        .issuer(iss)
        .subject(sub)
        .audience(aud)
        .issueTime(Date.from(now))
        .expirationTime(Date.from(now.plusSeconds(60)))
        .jwtID(jti)
        .build()
    )
  }

  private def jwtForm(a: String, extra: (String, String)*): TokenRequestForm =
    TokenRequestForm.of(
      (List(
        "client_assertion_type" -> ClientAuthMethod.JwtClientAssertionType,
        "client_assertion"      -> a
      ) ++ extra)*
    )

  test("client_secret_basic") {
    authenticator().flatMap { auth =>
      (
        auth.authenticate(basic, TokenRequestForm.of()),
        auth.authenticate(Some(BasicCredentials(clientId, "wrong")), TokenRequestForm.of()),
        auth.authenticate(Some(BasicCredentials("nobody", clientSecret.value)), TokenRequestForm.of()),
        auth.authenticate(basic, TokenRequestForm.of("client_id" -> "someone-else"))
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
        auth.authenticate(None, TokenRequestForm.of("client_id" -> postClient, "client_secret" -> postSecret.value)),
        auth.authenticate(None, TokenRequestForm.of("client_id" -> clientId, "client_secret" -> clientSecret.value))
      ).tupled.map { case (allowed, refused) =>
        assertEquals(allowed.map(_.map(_.method)), Right(Some(ClientAuthMethod.SecretPost)))
        assert(refused.left.exists(_.error == OAuthErrorCode.InvalidClient))
      }
    }
  }

  test("no credentials is not an error here; two methods are (RFC 6749 section 2.3)") {
    authenticator().flatMap { auth =>
      (
        auth.authenticate(None, TokenRequestForm.of("client_id" -> clientId)),
        auth.authenticate(basic, TokenRequestForm.of("client_secret" -> clientSecret.value))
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
    authenticator(ClientAuthenticationConfig(aIssuer, aTokenEndpoint, acceptTokenEndpointAudience = true))
      .flatMap(_.authenticate(None, jwtForm(assertion(aud = aTokenEndpoint))))
      .map(r => assert(r.exists(_.isDefined), r))
  }

  test("methods lists the configured methods, in the enum's order") {
    authenticator().map { auth =>
      assertEquals(
        auth.methods,
        List(
          ClientAuthMethod.SecretBasic,
          ClientAuthMethod.SecretPost,
          ClientAuthMethod.PrivateKeyJwt
        )
      )
    }
  }

  test("a method the config does not accept is refused, even for a client registered for it") {
    val secretsOnly =
      ClientAuthenticationConfig(aIssuer, aTokenEndpoint, methods = Set(ClientAuthMethod.SecretBasic))
    authenticator(secretsOnly).flatMap { auth =>
      assertEquals(auth.methods, List(ClientAuthMethod.SecretBasic))
      auth.authenticate(None, jwtForm(assertion())).map { r =>
        assertEquals(r.left.map(_.error), Left(OAuthErrorCode.InvalidClient))
      }
    }
  }

  test("an unknown client id fails like a wrong secret") {
    authenticator().flatMap { auth =>
      auth.authenticate(Some(BasicCredentials("nobody", clientSecret.value)), TokenRequestForm.of()).map { r =>
        assertEquals(r.left.map(_.description), Left(Some("client authentication failed")))
      }
    }
  }

}
