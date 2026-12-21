package identitychaining.http

import munit.FunSuite

import identitychaining.IdentityChaining
import identitychaining.http.TokenResponseBodies.TokenBody
import identitychaining.model.*
import identitychaining.oauth.TokenResponse

class TokenResponseBodiesSuite extends FunSuite {

  test("a token exchange response is sent with issued_token_type jwt and token_type N_A (RFC 10092 section 2.3.3)") {
    val body = TokenBody.from(TokenResponse.TokenExchange(Assertion.signed("a.b.c"), Some(60L)))
    assertEquals(body, TokenBody("a.b.c", Some(IdentityChaining.JwtTokenType), "N_A", Some(60L), None))
  }

  test("an access token response is sent without issued_token_type") {
    val body = TokenBody.from(TokenResponse.AccessToken(IssuedToken.signed("x.y.z"), "Bearer", Some(300L)))
    assertEquals(body, TokenBody("x.y.z", None, "Bearer", Some(300L), None))
  }
}
