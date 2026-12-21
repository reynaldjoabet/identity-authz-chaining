package identitychaining.core.service

import munit.FunSuite

import identitychaining.core.domain.*
import identitychaining.testkit.TestValues.*

class WellKnownServiceSuite extends FunSuite {

  test("AS metadata URLs follow RFC 8414 section 3 and OIDC Discovery") {
    assertEquals(
      WellKnownService.authorizationServer(aIssuer): String,
      "https://as.a.example/.well-known/oauth-authorization-server/auth"
    )
    assertEquals(
      WellKnownService.openIdConfiguration(aIssuer): String,
      "https://as.a.example/auth/.well-known/openid-configuration"
    )
    val root = valid(IssuerId.either("https://as.a.example"))
    assertEquals(
      WellKnownService.authorizationServer(root): String,
      "https://as.a.example/.well-known/oauth-authorization-server"
    )
  }

  test("RFC 9728 metadata URL puts the well-known segment before the path") {
    assertEquals(
      WellKnownService
        .protectedResource(valid(HttpsUrl.either("https://api.b.example/tenant/1")))
        .map(u => u: String),
      Right("https://api.b.example/.well-known/oauth-protected-resource/tenant/1")
    )
    assert(WellKnownService.protectedResource(valid(HttpsUrl.either("https://api.b.example/?x=1"))).isLeft)
  }
}
