package identitychaining.core.domain.jwtgrant

import com.github.plokhotnyuk.jsoniter_scala.core.*
import munit.FunSuite

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.{AccessTokenType, TokenRequestForm}
import identitychaining.core.json.readJson
import identitychaining.testkit.TestValues.*

/** The access token request and response as the client and B's token endpoint exchange them. */
class AccessTokenMessagesSuite extends FunSuite {

  private def read(json: String): Either[String, AccessTokenResponse] =
    readJson[AccessTokenResponse](json.getBytes("UTF-8"))

  test("the request the client writes is the request B's token endpoint reads") {
    val request = AccessTokenRequest(
      Assertion.signed("a.b.c"),
      Some(Set(Scope("read"), Scope("write"))),
      Some(valid(ResourceUri.either("https://api.b.example")))
    )
    assertEquals(AccessTokenRequest.from(TokenRequestForm.of(request.toForm*)), Right(request))
  }

  test("the response is sent without issued_token_type") {
    val response =
      AccessTokenResponse(IssuedToken.signed("x.y.z"), AccessTokenType.Bearer, Some(300L), Some(Set(Scope("read"))))
    assertEquals(
      writeToString(response),
      """{"access_token":"x.y.z","token_type":"Bearer","expires_in":300,"scope":"read"}"""
    )
  }

  test("read: a refresh_token and other unknown fields are skipped") {
    assertEquals(
      read("""{"access_token":"x.y.z","token_type":"Bearer","expires_in":300,"refresh_token":"r"}"""),
      Right(AccessTokenResponse(IssuedToken.signed("x.y.z"), AccessTokenType.Bearer, Some(300L)))
    )
  }

  test("read: token_type is checked against RFC 6749 appendix A.13") {
    assert(
      read("""{"access_token":"x.y.z","token_type":"not a type"}""").left.exists(
        _.contains("token type: Should be a type name")
      )
    )
  }

  test("read: a response without access_token or token_type is refused") {
    assert(read("""{"token_type":"Bearer"}""").left.exists(_.contains("missing required field \"access_token\"")))
    assert(read("""{"access_token":"x.y.z"}""").left.exists(_.contains("missing required field \"token_type\"")))
  }
}
