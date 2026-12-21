package identitychaining.oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import munit.FunSuite

import identitychaining.model.*

class TokenResponseSuite extends FunSuite {

  private def read(json: String): Either[String, TokenResponse] =
    Json.read[TokenResponse](json.getBytes("UTF-8"))

  test("a token exchange response is sent with issued_token_type jwt and token_type N_A (RFC 10092 section 2.3.3)") {
    val json = writeToString[TokenResponse](TokenResponse.TokenExchange(Assertion.signed("a.b.c"), Some(60L)))
    assertEquals(
      json,
      """{"access_token":"a.b.c","issued_token_type":"urn:ietf:params:oauth:token-type:jwt","token_type":"N_A","expires_in":60}"""
    )
  }

  test("an access token response is sent without issued_token_type") {
    val response =
      TokenResponse.AccessToken(IssuedToken.signed("x.y.z"), "Bearer", Some(300L), Some(Set(Scope("read"))))
    assertEquals(
      writeToString[TokenResponse](response),
      """{"access_token":"x.y.z","token_type":"Bearer","expires_in":300,"scope":"read"}"""
    )
  }

  test("read: issued_token_type jwt makes a token exchange response; unknown fields and nulls are skipped") {
    val exchange = read(
      """{"access_token":"a.b.c","issued_token_type":"urn:ietf:params:oauth:token-type:jwt","token_type":"N_A","refresh_token":"r","scope":null}"""
    )
    assertEquals(exchange, Right(TokenResponse.TokenExchange(Assertion.signed("a.b.c"), None)))
    val access = read("""{"access_token":"x.y.z","token_type":"Bearer","expires_in":300}""")
    assertEquals(access, Right(TokenResponse.AccessToken(IssuedToken.signed("x.y.z"), "Bearer", Some(300L))))
  }

  test("read: a response without access_token or token_type is refused") {
    assert(read("""{"token_type":"Bearer"}""").left.exists(_.contains("access_token is missing")))
    assert(read("""{"access_token":"x.y.z"}""").left.exists(_.contains("token_type is missing")))
  }
}
