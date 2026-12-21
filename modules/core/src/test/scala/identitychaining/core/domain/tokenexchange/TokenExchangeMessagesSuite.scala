package identitychaining.core.domain.tokenexchange

import cats.data.Ior
import com.github.plokhotnyuk.jsoniter_scala.core.*
import munit.FunSuite

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.{OAuthErrorCode, TokenRequestForm}
import identitychaining.core.json.readJson
import identitychaining.testkit.TestValues.*

/** The token exchange request and response as the client and A's token endpoint exchange them. */
class TokenExchangeMessagesSuite extends FunSuite {

  private def read(json: String): Either[String, TokenExchangeResponse] =
    readJson[TokenExchangeResponse](json.getBytes("UTF-8"))

  test("the request the client writes is the request A's token endpoint reads") {
    val request = TokenExchangeRequest(
      valid(SubjectToken.either("eyJ.subject.token")),
      TokenTypeId.AccessToken,
      Ior.both(valid(ResourceUri.either("https://as.b.example/auth")), Audience("b.example")),
      Some(Set(Scope("read")))
    )
    assertEquals(TokenExchangeRequest.from(TokenRequestForm.of(request.toForm*)), Right(request))
  }

  test("a request that names no target is refused (RFC 10092 section 2.3.1)") {
    val form = TokenRequestForm.of(
      "subject_token"      -> "eyJ.subject.token",
      "subject_token_type" -> TokenTypeId.AccessToken
    )
    assertEquals(TokenExchangeRequest.from(form).left.map(_.error), Left(OAuthErrorCode.InvalidTarget))
  }

  test("the response is sent with issued_token_type jwt and token_type N_A (RFC 10092 section 2.3.3)") {
    val json = writeToString(TokenExchangeResponse(Assertion.signed("a.b.c"), Some(60L)))
    assertEquals(
      json,
      """{"access_token":"a.b.c","issued_token_type":"urn:ietf:params:oauth:token-type:jwt","token_type":"N_A","expires_in":60}"""
    )
  }

  test("read: unknown fields and nulls are skipped") {
    assertEquals(
      read(
        """{"access_token":"a.b.c","issued_token_type":"urn:ietf:params:oauth:token-type:jwt","token_type":"N_A","x":[1],"scope":null}"""
      ),
      Right(TokenExchangeResponse(Assertion.signed("a.b.c"), None))
    )
  }

  test("read: a response that is not a JWT authorization grant is refused") {
    assert(read("""{"access_token":"a.b.c","token_type":"Bearer"}""").left.exists(_.contains("issued_token_type")))
    assert(
      read(
        """{"access_token":"a.b.c","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"}"""
      ).left.exists(_.contains("issued_token_type"))
    )
  }
}
