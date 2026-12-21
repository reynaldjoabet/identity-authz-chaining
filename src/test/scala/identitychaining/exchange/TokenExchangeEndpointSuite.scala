package identitychaining.exchange

import cats.effect.IO
import cats.syntax.all.*
import java.time.Instant
import munit.CatsEffectSuite
import scala.jdk.CollectionConverters.*

import identitychaining.IdentityChaining
import identitychaining.model.*
import identitychaining.oauth.*
import identitychaining.testkit.DomainA.*
import identitychaining.testkit.Results.*
import identitychaining.testkit.TestValues.*

class TokenExchangeEndpointSuite extends CatsEffectSuite {

  private def exchange(form: Form, creds: Option[BasicCredentials] = basic) =
    exchangeEndpoint().flatMap(_.handle(creds, form))

  test("issues a JWT grant for B's AS, as in RFC 10092 section 2.3.3") {
    exchange(exchangeForm(accessToken(), "resource" -> bAsResource)).map { result =>
      val response = tokenOf(result)
      assertEquals(response.tokenType, "N_A")
      assertEquals(response.issuedTokenType, Some(TokenTypeId.Jwt))
      assertEquals(response.expiresIn, 60L)
      val (header, claims) = claimsOf(response.accessToken)
      assertEquals(header.getType.getType, "JWT")
      assertEquals(header.getKeyID, "2813308004")
      assertEquals(claims.getIssuer, aIssuer: String)
      assertEquals(claims.getSubject, user: String)
      assertEquals(claims.getAudience.asScala.toList, List(bIssuer: String))
      assertEquals(claims.getExpirationTime.getTime - claims.getIssueTime.getTime, 60000L)
      assert(Option(claims.getJWTID).exists(_.nonEmpty))
      assertEquals(claims.getStringClaim("client_id"), clientId: String)
      assertEquals(claims.getStringClaim("scope"), "read write")
    }
  }

  test("the target can be named by audience instead of resource") {
    exchange(exchangeForm(accessToken(), "audience" -> "b.example")).map(r => assert(tokenOf(r).expiresIn > 0))
  }

  test("aud can name B's token endpoint instead of its issuer") {
    val partner = partnerB.copy(audience = GrantAudience.TokenEndpoint(bTokenEndpoint))
    exchangeEndpoint(partners = List(partner))
      .flatMap(_.handle(basic, exchangeForm(accessToken(), "resource" -> bAsResource)))
      .map(r =>
        assertEquals(claimsOf(tokenOf(r).accessToken)._2.getAudience.asScala.toList, List(bTokenEndpoint: String))
      )
  }

  test("only the partner's forwardClaims are copied (data minimization, section 2.5)") {
    exchange(exchangeForm(accessToken(), "resource" -> bAsResource)).map { r =>
      val claims = claimsOf(tokenOf(r).accessToken)._2
      assertEquals(claims.getStringClaim("email"), "johndoe@a.example")
      assertEquals(Option(claims.getClaim("employee_number")), None)
    }
  }

  test("the grant does not outlive the subject_token") {
    exchange(exchangeForm(accessToken(lifetimeSeconds = 20), "resource" -> bAsResource)).map { r =>
      assert(tokenOf(r).expiresIn <= 20L, tokenOf(r).expiresIn)
    }
  }

  test("the scope is narrowed to what was asked for, and reported when it differs") {
    for {
      asked <- exchange(exchangeForm(accessToken(), "resource" -> bAsResource, "scope" -> "read"))
      wider <- exchange(exchangeForm(accessToken(), "resource" -> bAsResource, "scope" -> "read admin"))
      none  <- exchange(exchangeForm(accessToken(), "resource" -> bAsResource, "scope" -> "admin"))
    } yield {
      assertEquals(claimsOf(tokenOf(asked).accessToken)._2.getStringClaim("scope"), "read")
      assertEquals(tokenOf(asked).scope, None)
      assertEquals(tokenOf(wider).scope, Some(scopes("read")))
      expectError(none, "invalid_scope")
    }
  }

  test("the partner's scopes cap the grant") {
    exchangeEndpoint(partners = List(partnerB.copy(scopes = Some(scopes("read")))))
      .flatMap(_.handle(basic, exchangeForm(accessToken(), "resource" -> bAsResource)))
      .map(r => assertEquals(claimsOf(tokenOf(r).accessToken)._2.getStringClaim("scope"), "read"))
  }

  test("the client must authenticate (section 5.1)") {
    for {
      none  <- exchange(exchangeForm(accessToken(), "resource" -> bAsResource), None)
      wrong <- exchange(
        exchangeForm(accessToken(), "resource" -> bAsResource),
        Some(BasicCredentials(clientId, "wrong"))
      )
    } yield {
      assertEquals(errorOf(none, "invalid_client").status, 401)
      val e = errorOf(wrong, "invalid_client")
      assert(e.basicChallenge)
    }
  }

  test("a subject_token issued to another client is refused (section 5.3)") {
    exchange(exchangeForm(accessToken(client = otherClient), "resource" -> bAsResource)).map { r =>
      assertEquals(errorOf(r, "invalid_request").description, "subject_token was not issued to this client")
    }
  }

  test("an invalid subject_token is invalid_request (RFC 8693 section 2.2.2)") {
    val past = Instant.now().minusSeconds(7200)
    List(
      accessToken(now = past),
      accessToken(key = strangerKey),
      accessToken(typ = "JWT"),
      accessToken(issuer = bIssuer),
      valid(SubjectToken.either("not-a-jwt"))
    ).traverse(t => exchange(exchangeForm(t, "resource" -> bAsResource)))
      .map(_.foreach(expectError(_, "invalid_request")))
  }

  test("the target must be a known partner, named once") {
    for {
      missing <- exchange(exchangeForm(accessToken()))
      unknown <- exchange(exchangeForm(accessToken(), "resource" -> "https://as.c.example/"))
      differ  <- exchangeEndpoint(
        partners = List(partnerB, PartnerDomain(DomainId("c"), bIssuer, audiences = Set(Audience("c.example"))))
      ).flatMap(_.handle(basic, exchangeForm(accessToken(), "resource" -> bAsResource, "audience" -> "c.example")))
      two <- exchange(
        exchangeForm(accessToken(), "resource" -> bAsResource, "resource" -> "https://as.c.example/")
      )
    } yield List(missing, unknown, differ, two).foreach(expectError(_, "invalid_target"))
  }

  test("a partner can be limited to some clients") {
    exchangeEndpoint(partners = List(partnerB.copy(allowedClients = Some(Set(otherClient)))))
      .flatMap(_.handle(basic, exchangeForm(accessToken(), "resource" -> bAsResource)))
      .map(expectError(_, "invalid_target"))
  }

  test("only a JWT can be requested, and actor_token is refused") {
    for {
      idJag <- exchange(
        exchangeForm(
          accessToken(),
          "resource"             -> bAsResource,
          "requested_token_type" -> "urn:ietf:params:oauth:token-type:id-jag"
        )
      )
      jwt <- exchange(
        exchangeForm(accessToken(), "resource" -> bAsResource, "requested_token_type" -> IdentityChaining.JwtTokenType)
      )
      actor <- exchange(
        exchangeForm(
          accessToken(),
          "resource"         -> bAsResource,
          "actor_token"      -> "x",
          "actor_token_type" -> IdentityChaining.AccessTokenType
        )
      )
      unsupported <- exchange(
        Form.of(
          "grant_type"         -> IdentityChaining.TokenExchangeGrantType,
          "subject_token"      -> accessToken().value,
          "subject_token_type" -> "urn:ietf:params:oauth:token-type:saml2",
          "resource"           -> bAsResource
        )
      )
    } yield {
      expectError(idJag, "invalid_request")
      assert(jwt.isRight)
      expectError(actor, "invalid_request")
      expectError(unsupported, "invalid_request")
    }
  }

  test("claims transcription can rename the subject but not widen the scope") {
    val rename: GrantTranscription[IO] =
      (s, _, _, scope) => IO.pure(Right(GrantContent(Subject("doe.john@b.example"), scope, s.claims.empty)))
    val widen: GrantTranscription[IO] =
      (s, _, _, _) => IO.pure(Right(GrantContent(s.subject, Some(scopes("read", "admin")), Map.empty)))
    for {
      renamed <- exchangeEndpoint(transcription = rename)
        .flatMap(_.handle(basic, exchangeForm(accessToken(), "resource" -> bAsResource)))
      widened <- exchangeEndpoint(transcription = widen)
        .flatMap(_.handle(basic, exchangeForm(accessToken(), "resource" -> bAsResource)))
    } yield {
      assertEquals(claimsOf(tokenOf(renamed).accessToken)._2.getSubject, "doe.john@b.example")
      expectError(widened, "invalid_scope")
    }
  }

  test("the wrong grant_type is refused") {
    exchange(Form.of("grant_type" -> IdentityChaining.JwtBearerGrantType)).map(expectError(_, "unsupported_grant_type"))
  }

  test("PartnerDomains refuses ambiguous configuration") {
    val clash = PartnerDomain(DomainId("c"), bIssuer, resources = Set(bAsResource))
    assert(PartnerDomains.of(List(partnerB, clash)).isLeft)
    assert(PartnerDomains.of(List(partnerB, partnerB)).isLeft)
    assert(PartnerDomains.of(List(PartnerDomain(DomainId("c"), bIssuer))).isLeft)
  }
}
