package identitychaining.model.metadata

import munit.FunSuite

import identitychaining.model.*
import identitychaining.testkit.TestValues.*

class WellKnownSuite extends FunSuite {

  test("AS metadata URLs follow RFC 8414 section 3 and OIDC Discovery") {
    assertEquals(
      WellKnown.authorizationServer(aIssuer): String,
      "https://as.a.example/.well-known/oauth-authorization-server/auth"
    )
    assertEquals(
      WellKnown.openIdConfiguration(aIssuer): String,
      "https://as.a.example/auth/.well-known/openid-configuration"
    )
    val root = valid(IssuerId.either("https://as.a.example"))
    assertEquals(
      WellKnown.authorizationServer(root): String,
      "https://as.a.example/.well-known/oauth-authorization-server"
    )
  }

  test("RFC 9728 metadata URL puts the well-known segment before the path") {
    assertEquals(
      WellKnown
        .protectedResource(valid(HttpsUrl.either("https://api.b.example/tenant/1")))
        .map(u => u: String),
      Right("https://api.b.example/.well-known/oauth-protected-resource/tenant/1")
    )
    assert(WellKnown.protectedResource(valid(HttpsUrl.either("https://api.b.example/?x=1"))).isLeft)
  }
}
