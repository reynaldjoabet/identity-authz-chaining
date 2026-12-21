package identitychaining.redemption

import cats.effect.IO
import cats.syntax.all.*
import java.time.Instant
import java.util.Date
import munit.CatsEffectSuite
import scala.jdk.CollectionConverters.*

import identitychaining.jwt.ExpectedType
import identitychaining.model.*
import identitychaining.oauth.*
import identitychaining.testkit.DomainB.*
import identitychaining.testkit.Results.*
import identitychaining.testkit.TestValues.*

class RedemptionEndpointSuite extends CatsEffectSuite {

  private def redeem(form: Form, creds: Option[BasicCredentials] = basic) =
    redemptionEndpoint().flatMap(_.handle(creds, form))

  test("issues an access token for a valid grant, with no refresh token (section 2.4.3)") {
    redeem(redeemForm(grant(grantClaims().claim("scope", "read write").claim("email", "johndoe@a.example").build())))
      .map { result =>
        val response = tokenOf(result)
        assertEquals(response.tokenType, "Bearer")
        assertEquals(response.issuedTokenType, None)
        val (header, claims) = claimsOf(response.accessToken)
        assertEquals(header.getType.getType, "at+jwt")
        assertEquals(claims.getIssuer, bIssuer: String)
        assertEquals(claims.getSubject, "a/johndoe@a.example")
        assertEquals(claims.getStringClaim("client_id"), clientId: String)
        assertEquals(claims.getStringClaim("scope"), "read write")
        assertEquals(claims.getStringClaim("email"), "johndoe@a.example")
      }
  }

  test("the token endpoint is accepted as aud (RFC 7523 section 3)") {
    redeem(redeemForm(grant(grantClaims().audience(bTokenEndpoint).build()))).map(r => assert(r.isRight, r))
  }

  test("each grant is accepted once (section 5.5)") {
    val g = grant()
    redemptionEndpoint().flatMap { ep =>
      (ep.handle(basic, redeemForm(g)), ep.handle(basic, redeemForm(g))).tupled.map { case (first, second) =>
        assert(first.isRight, first)
        assertEquals(errorOf(second, "invalid_grant").description, "grant was already used")
      }
    }
  }

  test("RFC 7523 section 3 checks refuse bad grants with invalid_grant") {
    val now = Instant.now()
    val bad = List(
      "untrusted issuer" -> grant(grantClaims().issuer(bIssuer).build()),
      "other audience"   -> grant(grantClaims().audience("https://as.c.example/").build()),
      "two audiences" -> grant(grantClaims().audience(List[String](bIssuer, "https://as.c.example/").asJava).build()),
      "no sub"        -> grant(grantClaims().subject(null).build()),
      "no exp"        -> grant(grantClaims().expirationTime(null).build()),
      "expired"       -> grant(grantClaims(now.minusSeconds(600)).build()),
      "no iat"        -> grant(grantClaims().issueTime(null).build()),
      "no jti"        -> grant(grantClaims().jwtID(null).build()),
      "too long"      -> grant(grantClaims().expirationTime(Date.from(now.plusSeconds(3600))).build()),
      "nbf in the future"   -> grant(grantClaims().notBeforeTime(Date.from(now.plusSeconds(600))).build()),
      "other key, same kid" -> grant(key = strangerKey),
      "access token typ"    -> grant(typ = Some("at+jwt")),
      "WAG typ"             -> grant(typ = Some("oauth-wag+jwt")),
      "ID-JAG typ"          -> grant(typ = Some("oauth-id-jag+jwt"))
    )
    bad.traverse { case (name, g) => redeem(redeemForm(g)).map(name -> _) }.map {
      _.foreach { case (name, r) =>
        r match {
          case Left(e)  => assertEquals(e.error.value, "invalid_grant", s"$name: ${e.description}")
          case Right(_) => fail(s"$name: accepted")
        }
      }
    }
  }

  test("A's access token is not accepted as a grant, even with the right aud") {
    val accessTokenForB = sign(aKey, Some("at+jwt"), grantClaims().claim("client_id", clientId).build())
    redeem(redeemForm(accessTokenForB)).map(expectError(_, "invalid_grant"))
  }

  test("a domain can expect an explicit typ") {
    val typed = trustedA.copy(expectedType = ExpectedType.Explicit("example-chain+jwt"))
    redemptionEndpoint(domains = List(typed)).flatMap { ep =>
      (
        ep.handle(basic, redeemForm(grant(typ = Some("application/EXAMPLE-chain+jwt")))),
        ep.handle(basic, redeemForm(grant()))
      ).tupled.map { case (ok, untyped) =>
        assert(ok.isRight, ok)
        expectError(untyped, "invalid_grant")
      }
    }
  }

  test("an unknown subject is refused (section 2.4.2: MUST deny)") {
    val known = SubjectMapper.table[IO](Map((domainA, Subject("someone@a.example")) -> Subject("someone")))
    val table = SubjectMapper.table[IO](Map((domainA, user) -> Subject("doe.john@b.example")))
    for {
      unknown <- redemptionEndpoint(subjects = known).flatMap(_.handle(basic, redeemForm(grant())))
      mapped  <- redemptionEndpoint(subjects = table).flatMap(_.handle(basic, redeemForm(grant())))
    } yield {
      expectError(unknown, "invalid_grant")
      assertEquals(claimsOf(tokenOf(mapped).accessToken)._2.getSubject, "doe.john@b.example")
    }
  }

  test("scope is narrowed by the grant, the domain and the request") {
    val limited = trustedA.copy(scopes = Some(scopes("read", "admin")))
    val g       = () => grant(grantClaims().claim("scope", "read write").build())
    redemptionEndpoint(domains = List(limited)).flatMap { ep =>
      (
        ep.handle(basic, redeemForm(g())),
        ep.handle(basic, redeemForm(g(), "scope" -> "read write")),
        ep.handle(basic, redeemForm(g(), "scope" -> "admin"))
      ).tupled.map { case (all, asked, none) =>
        assertEquals(tokenOf(all).scope, Some(scopes("read")))
        assertEquals(tokenOf(asked).scope, Some(scopes("read")))
        expectError(none, "invalid_scope")
      }
    }
  }

  test("a domain can be limited to some resources") {
    val limited = trustedA.copy(resources = Some(Set(bApi)))
    redemptionEndpoint(domains = List(limited)).flatMap { ep =>
      (
        ep.handle(basic, redeemForm(grant(), "resource" -> bApi)),
        ep.handle(basic, redeemForm(grant(), "resource" -> "https://admin.b.example/"))
      ).tupled.map { case (ok, refused) =>
        assertEquals(claimsOf(tokenOf(ok).accessToken)._2.getAudience.asScala.toList, List(bApi: String))
        expectError(refused, "invalid_target")
      }
    }
  }

  test("the client must authenticate unless the config says otherwise") {
    for {
      required <- redeem(redeemForm(grant()), None)
      optional <- redemptionEndpoint(config = redemptionConfig.copy(requireClientAuthentication = false))
        .flatMap(_.handle(None, redeemForm(grant())))
    } yield {
      expectError(required, "invalid_client")
      assert(optional.isRight, optional)
    }
  }

  test("a malformed assertion or request is refused") {
    for {
      notJwt  <- redeem(redeemForm("not-a-jwt"))
      missing <- redeem(Form.of("grant_type" -> identitychaining.IdentityChaining.JwtBearerGrantType))
      twice   <- redeem(redeemForm(grant(), "scope" -> "read", "scope" -> "write"))
    } yield {
      expectError(notJwt, "invalid_grant")
      expectError(missing, "invalid_request")
      expectError(twice, "invalid_request")
    }
  }

  test("TrustedDomains refuses an issuer trusted twice") {
    assert(TrustedDomains.of(List(trustedA, trustedA.copy(id = DomainId("a2")))).isLeft)
  }
}
