package identitychaining.jwtgrant.service

import cats.effect.IO
import cats.syntax.all.*
import java.time.Instant
import java.util.Date
import munit.CatsEffectSuite
import scala.jdk.CollectionConverters.*

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.ExpectedJwtType
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, TokenRequestForm}
import identitychaining.jwtgrant.persistence.InMemoryTrustedDomainRepository
import identitychaining.testkit.CatsDomainB.*
import identitychaining.testkit.DomainB.*
import identitychaining.testkit.Results.*
import identitychaining.testkit.TestValues.*

class AccessTokenServiceSuite extends CatsEffectSuite {

  private def requestAccessToken(form: TokenRequestForm, creds: Option[BasicCredentials] = basic) =
    accessTokenService().flatMap(_.handle(creds, form))

  test("issues an access token for a valid grant, with no refresh token (section 2.4.3)") {
    requestAccessToken(
      jwtBearerForm(grant(grantClaims().claim("scope", "read write").claim("email", "johndoe@a.example").build()))
    )
      .map { result =>
        val response = tokenOf(result)
        assertEquals(response.tokenType: String, "Bearer")
        val (header, claims) = claimsOf(response.accessToken.value)
        assertEquals(header.getType.getType, "at+jwt")
        assertEquals(claims.getIssuer, bIssuer: String)
        assertEquals(claims.getSubject, "a/johndoe@a.example")
        assertEquals(claims.getStringClaim("client_id"), clientId: String)
        assertEquals(claims.getStringClaim("scope"), "read write")
        assertEquals(claims.getStringClaim("email"), "johndoe@a.example")
      }
  }

  test("the token endpoint is accepted as aud (RFC 7523 section 3)") {
    requestAccessToken(jwtBearerForm(grant(grantClaims().audience(bTokenEndpoint).build()))).map(r =>
      assert(r.isRight, r)
    )
  }

  test("each grant is accepted once (section 5.5)") {
    val g = grant()
    accessTokenService().flatMap { ep =>
      (ep.handle(basic, jwtBearerForm(g)), ep.handle(basic, jwtBearerForm(g))).tupled.map { case (first, second) =>
        assert(first.isRight, first)
        assertEquals(errorOf(second, "invalid_grant").description, Some("grant was already used"))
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
    bad.traverse { case (name, g) => requestAccessToken(jwtBearerForm(g)).map(name -> _) }.map {
      _.foreach { case (name, r) =>
        r match {
          case Left(e)  => assertEquals(e.error: String, "invalid_grant", s"$name: ${e.description}")
          case Right(_) => fail(s"$name: accepted")
        }
      }
    }
  }

  test("A's access token is not accepted as a grant, even with the right aud") {
    val accessTokenForB = sign(aKey, Some("at+jwt"), grantClaims().claim("client_id", clientId).build())
    requestAccessToken(jwtBearerForm(accessTokenForB)).map(expectError(_, "invalid_grant"))
  }

  test("a domain can expect an explicit typ") {
    val typed = trustedA.copy(expectedType = ExpectedJwtType.Explicit("example-chain+jwt"))
    accessTokenService(domains = List(typed)).flatMap { ep =>
      (
        ep.handle(basic, jwtBearerForm(grant(typ = Some("application/EXAMPLE-chain+jwt")))),
        ep.handle(basic, jwtBearerForm(grant()))
      ).tupled.map { case (ok, untyped) =>
        assert(ok.isRight, ok)
        expectError(untyped, "invalid_grant")
      }
    }
  }

  test("an unknown subject is refused (section 2.4.2: MUST deny)") {
    val known =
      SubjectTranscriptionService.fromTable[IO](Map((domainA, Subject("someone@a.example")) -> Subject("someone")))
    val table = SubjectTranscriptionService.fromTable[IO](Map((domainA, user) -> Subject("doe.john@b.example")))
    for {
      unknown <- accessTokenService(subjects = known).flatMap(_.handle(basic, jwtBearerForm(grant())))
      mapped  <- accessTokenService(subjects = table).flatMap(_.handle(basic, jwtBearerForm(grant())))
    } yield {
      expectError(unknown, "invalid_grant")
      assertEquals(claimsOf(tokenOf(mapped).accessToken.value)._2.getSubject, "doe.john@b.example")
    }
  }

  test("scope is narrowed by the grant, the domain and the request") {
    val limited = trustedA.copy(scopes = Some(scopes("read", "admin")))
    val g       = () => grant(grantClaims().claim("scope", "read write").build())
    accessTokenService(domains = List(limited)).flatMap { ep =>
      (
        ep.handle(basic, jwtBearerForm(g())),
        ep.handle(basic, jwtBearerForm(g(), "scope" -> "read write")),
        ep.handle(basic, jwtBearerForm(g(), "scope" -> "admin"))
      ).tupled.map { case (all, asked, none) =>
        assertEquals(tokenOf(all).scope, Some(scopes("read")))
        assertEquals(tokenOf(asked).scope, Some(scopes("read")))
        expectError(none, "invalid_scope")
      }
    }
  }

  test("with no scope in the grant or the domain, a request for one is refused: nobody granted it") {
    for {
      asked <- requestAccessToken(jwtBearerForm(grant(), "scope" -> "admin"))
      none  <- requestAccessToken(jwtBearerForm(grant()))
    } yield {
      expectError(asked, "invalid_scope")
      assertEquals(Option(claimsOf(tokenOf(none).accessToken.value)._2.getClaim("scope")), None)
    }
  }

  test("without a scope in the grant, the domain's scopes are the limit") {
    accessTokenService(domains = List(trustedA.copy(scopes = Some(scopes("read"))))).flatMap { ep =>
      (
        ep.handle(basic, jwtBearerForm(grant(), "scope" -> "read admin")),
        ep.handle(basic, jwtBearerForm(grant(), "scope" -> "admin"))
      ).tupled.map { case (some, none) =>
        assertEquals(tokenOf(some).scope, Some(scopes("read")))
        expectError(none, "invalid_scope")
      }
    }
  }

  test("a request without resource is refused, and does not use up the grant (RFC 9068 requires aud)") {
    val g       = grant()
    val without = TokenRequestForm.of("grant_type" -> GrantType.JwtBearer.value, "assertion" -> g)
    accessTokenService().flatMap { ep =>
      (ep.handle(basic, without), ep.handle(basic, jwtBearerForm(g))).tupled.map { case (refused, retried) =>
        expectError(refused, "invalid_target")
        assertEquals(claimsOf(tokenOf(retried).accessToken.value)._2.getAudience.asScala.toList, List(bApi: String))
      }
    }
  }

  test("defaultAudience is the aud of a request without resource, within the domain's resources") {
    val config    = jwtAuthorizationGrantConfig.copy(defaultAudience = Some(bApi))
    val elsewhere = trustedA.copy(resources = Some(Set(bAsResource)))
    def request() = TokenRequestForm.of("grant_type" -> GrantType.JwtBearer.value, "assertion" -> grant())
    for {
      ok      <- accessTokenService(config).flatMap(_.handle(basic, request()))
      refused <- accessTokenService(config, domains = List(elsewhere)).flatMap(_.handle(basic, request()))
    } yield {
      assertEquals(claimsOf(tokenOf(ok).accessToken.value)._2.getAudience.asScala.toList, List(bApi: String))
      expectError(refused, "invalid_target")
    }
  }

  test("a domain can be limited to some resources") {
    val limited = trustedA.copy(resources = Some(Set(bApi)))
    accessTokenService(domains = List(limited)).flatMap { ep =>
      (
        ep.handle(basic, jwtBearerForm(grant(), "resource" -> bApi)),
        ep.handle(basic, jwtBearerForm(grant(), "resource" -> "https://admin.b.example/"))
      ).tupled.map { case (ok, refused) =>
        assertEquals(claimsOf(tokenOf(ok).accessToken.value)._2.getAudience.asScala.toList, List(bApi: String))
        expectError(refused, "invalid_target")
      }
    }
  }

  test("the client must authenticate unless the config says otherwise") {
    for {
      required <- requestAccessToken(jwtBearerForm(grant()), None)
      optional <- accessTokenService(config = jwtAuthorizationGrantConfig.copy(requireClientAuthentication = false))
        .flatMap(_.handle(None, jwtBearerForm(grant())))
    } yield {
      expectError(required, "invalid_client")
      assert(optional.isRight, optional)
    }
  }

  test("a malformed assertion or request is refused") {
    for {
      notJwt  <- requestAccessToken(jwtBearerForm("not-a-jwt"))
      missing <- requestAccessToken(
        TokenRequestForm.of("grant_type" -> GrantType.JwtBearer.value)
      )
      twice <- requestAccessToken(jwtBearerForm(grant(), "scope" -> "read", "scope" -> "write"))
    } yield {
      expectError(notJwt, "invalid_grant")
      expectError(missing, "invalid_request")
      expectError(twice, "invalid_request")
    }
  }

  test("InMemoryTrustedDomainRepository refuses an issuer trusted twice") {
    assert(InMemoryTrustedDomainRepository[IO](List(trustedA, trustedA.copy(id = DomainId("a2")))).isLeft)
  }
}
