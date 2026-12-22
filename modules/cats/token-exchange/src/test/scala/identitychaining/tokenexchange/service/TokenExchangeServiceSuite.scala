package identitychaining.tokenexchange.service

import cats.effect.IO
import cats.syntax.all.*
import java.time.Instant
import munit.CatsEffectSuite
import scala.jdk.CollectionConverters.*

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, TokenRequestForm}
import identitychaining.tokenexchange.domain.{GrantAudience, TargetDomain, TranscribedClaims}
import identitychaining.tokenexchange.persistence.InMemoryTargetDomainRepository
import identitychaining.testkit.CatsDomainA.*
import identitychaining.testkit.DomainA.*
import identitychaining.testkit.Results.*
import identitychaining.testkit.TestValues.*

class TokenExchangeServiceSuite extends CatsEffectSuite {

  private def exchange(form: TokenRequestForm, creds: Option[BasicCredentials] = basic) =
    tokenExchangeService().flatMap(_.handle(creds, form))

  test("issues a JWT grant for B's AS, as in RFC 10092 section 2.3.3") {
    exchange(tokenExchangeForm(accessToken(), "resource" -> bAsResource)).map { result =>
      val response = tokenOf(result)
      assertEquals(response.expiresIn, Some(60L))
      val (header, claims) = claimsOf(response.jwtAuthorizationGrant.value)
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
    exchange(tokenExchangeForm(accessToken(), "audience" -> "b.example")).map(r =>
      assert(tokenOf(r).expiresIn.exists(_ > 0))
    )
  }

  test("aud can name B's token endpoint instead of its issuer") {
    val target = targetB.copy(audience = GrantAudience.TokenEndpoint(bTokenEndpoint))
    tokenExchangeService(targets = List(target))
      .flatMap(_.handle(basic, tokenExchangeForm(accessToken(), "resource" -> bAsResource)))
      .map(r =>
        assertEquals(
          claimsOf(tokenOf(r).jwtAuthorizationGrant.value)._2.getAudience.asScala.toList,
          List(bTokenEndpoint: String)
        )
      )
  }

  test("only the target's forwardClaims are copied (data minimization, section 2.5)") {
    exchange(tokenExchangeForm(accessToken(), "resource" -> bAsResource)).map { r =>
      val claims = claimsOf(tokenOf(r).jwtAuthorizationGrant.value)._2
      assertEquals(claims.getStringClaim("email"), "johndoe@a.example")
      assertEquals(Option(claims.getClaim("employee_number")), None)
    }
  }

  test("the grant does not outlive the subject_token") {
    exchange(tokenExchangeForm(accessToken(lifetimeSeconds = 20), "resource" -> bAsResource)).map { r =>
      assert(tokenOf(r).expiresIn.exists(_ <= 20L), tokenOf(r).expiresIn)
    }
  }

  test("the scope is narrowed to what was asked for, and reported when it differs") {
    for {
      asked <- exchange(tokenExchangeForm(accessToken(), "resource" -> bAsResource, "scope" -> "read"))
      wider <- exchange(tokenExchangeForm(accessToken(), "resource" -> bAsResource, "scope" -> "read admin"))
      none  <- exchange(tokenExchangeForm(accessToken(), "resource" -> bAsResource, "scope" -> "admin"))
    } yield {
      assertEquals(claimsOf(tokenOf(asked).jwtAuthorizationGrant.value)._2.getStringClaim("scope"), "read")
      assertEquals(tokenOf(asked).scope, None)
      assertEquals(tokenOf(wider).scope, Some(scopes("read")))
      expectError(none, "invalid_scope")
    }
  }

  test("with no scope in the subject_token or the target, a request for one is refused: nobody granted it") {
    val token = accessToken(scope = None)
    for {
      asked <- exchange(tokenExchangeForm(token, "resource" -> bAsResource, "scope" -> "admin"))
      none  <- exchange(tokenExchangeForm(token, "resource" -> bAsResource))
    } yield {
      expectError(asked, "invalid_scope")
      assertEquals(Option(claimsOf(tokenOf(none).jwtAuthorizationGrant.value)._2.getClaim("scope")), None)
    }
  }

  test("the target's scopes cap the grant") {
    tokenExchangeService(targets = List(targetB.copy(scopes = Some(scopes("read")))))
      .flatMap(_.handle(basic, tokenExchangeForm(accessToken(), "resource" -> bAsResource)))
      .map(r => assertEquals(claimsOf(tokenOf(r).jwtAuthorizationGrant.value)._2.getStringClaim("scope"), "read"))
  }

  test("the client must authenticate (section 5.1)") {
    for {
      none  <- exchange(tokenExchangeForm(accessToken(), "resource" -> bAsResource), None)
      wrong <- exchange(
        tokenExchangeForm(accessToken(), "resource" -> bAsResource),
        Some(BasicCredentials(clientId, "wrong"))
      )
    } yield {
      assertEquals(errorOf(none, "invalid_client").status, 401)
      val e = errorOf(wrong, "invalid_client")
      assert(e.basicChallenge)
    }
  }

  test("a subject_token issued to another client is refused (section 5.3)") {
    exchange(tokenExchangeForm(accessToken(client = otherClient), "resource" -> bAsResource)).map { r =>
      assertEquals(errorOf(r, "invalid_request").description, Some("subject_token was not issued to this client"))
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
    ).traverse(t => exchange(tokenExchangeForm(t, "resource" -> bAsResource)))
      .map(_.foreach(expectError(_, "invalid_request")))
  }

  test("the target must be a known target, named once") {
    for {
      missing <- exchange(tokenExchangeForm(accessToken()))
      unknown <- exchange(tokenExchangeForm(accessToken(), "resource" -> "https://as.c.example/"))
      differ  <- tokenExchangeService(
        targets = List(targetB, TargetDomain(DomainId("c"), bIssuer, audiences = Set(Audience("c.example"))))
      ).flatMap(_.handle(basic, tokenExchangeForm(accessToken(), "resource" -> bAsResource, "audience" -> "c.example")))
      two <- exchange(
        tokenExchangeForm(accessToken(), "resource" -> bAsResource, "resource" -> "https://as.c.example/")
      )
    } yield List(missing, unknown, differ, two).foreach(expectError(_, "invalid_target"))
  }

  test("a target can be limited to some clients") {
    tokenExchangeService(targets = List(targetB.copy(allowedClients = Some(Set(otherClient)))))
      .flatMap(_.handle(basic, tokenExchangeForm(accessToken(), "resource" -> bAsResource)))
      .map(expectError(_, "invalid_target"))
  }

  test("only a JWT can be requested, and actor_token is refused") {
    for {
      idJag <- exchange(
        tokenExchangeForm(
          accessToken(),
          "resource"             -> bAsResource,
          "requested_token_type" -> "urn:ietf:params:oauth:token-type:id-jag"
        )
      )
      jwt <- exchange(
        tokenExchangeForm(
          accessToken(),
          "resource"             -> bAsResource,
          "requested_token_type" -> TokenTypeId.Jwt
        )
      )
      actor <- exchange(
        tokenExchangeForm(
          accessToken(),
          "resource"         -> bAsResource,
          "actor_token"      -> "x",
          "actor_token_type" -> TokenTypeId.AccessToken
        )
      )
      unsupported <- exchange(
        TokenRequestForm.of(
          "grant_type"         -> GrantType.TokenExchange.value,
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
    val rename: ClaimsTranscriptionService[IO] =
      (s, _, _, scope) => IO.pure(Right(TranscribedClaims(Subject("doe.john@b.example"), scope, s.claims.empty)))
    val widen: ClaimsTranscriptionService[IO] =
      (s, _, _, _) => IO.pure(Right(TranscribedClaims(s.subject, Some(scopes("read", "admin")), Map.empty)))
    for {
      renamed <- tokenExchangeService(transcription = rename)
        .flatMap(_.handle(basic, tokenExchangeForm(accessToken(), "resource" -> bAsResource)))
      widened <- tokenExchangeService(transcription = widen)
        .flatMap(_.handle(basic, tokenExchangeForm(accessToken(), "resource" -> bAsResource)))
    } yield {
      assertEquals(claimsOf(tokenOf(renamed).jwtAuthorizationGrant.value)._2.getSubject, "doe.john@b.example")
      expectError(widened, "invalid_scope")
    }
  }

  test("the wrong grant_type is refused") {
    exchange(TokenRequestForm.of("grant_type" -> GrantType.JwtBearer.value))
      .map(expectError(_, "unsupported_grant_type"))
  }

  test("InMemoryTargetDomainRepository refuses ambiguous configuration") {
    val clash = TargetDomain(DomainId("c"), bIssuer, resources = Set(bAsResource))
    assert(InMemoryTargetDomainRepository[IO](List(targetB, clash)).isLeft)
    assert(InMemoryTargetDomainRepository[IO](List(targetB, targetB)).isLeft)
    assert(InMemoryTargetDomainRepository[IO](List(TargetDomain(DomainId("c"), bIssuer))).isLeft)
  }
}
