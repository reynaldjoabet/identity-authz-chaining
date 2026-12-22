package identitychaining.authorizationserver.config

import munit.FunSuite

import identitychaining.core.domain.keys.{KeySource, RemoteKeys}
import identitychaining.testkit.TestValues.*

class KeySourceSettingsSuite extends FunSuite {

  test("key settings name exactly one source") {
    val fromMetadata = KeySourceSettings(issuerMetadata = Some(aIssuer))
    assertEquals(KeySourceSettings.toDomain(fromMetadata), Right(KeySource.Remote(RemoteKeys.FromMetadata(aIssuer))))
    assert(KeySourceSettings.toDomain(KeySourceSettings()).isLeft)
    assert(KeySourceSettings.toDomain(fromMetadata.copy(jwksUri = Some(aJwksUri))).isLeft)
  }
}
