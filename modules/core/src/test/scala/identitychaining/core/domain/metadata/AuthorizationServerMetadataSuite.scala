package identitychaining.core.domain.metadata

import java.nio.charset.StandardCharsets.UTF_8
import com.github.plokhotnyuk.jsoniter_scala.core.writeToString
import munit.FunSuite

import identitychaining.core.domain.oauth.{ClientAuthMethod, GrantType}
import identitychaining.core.json.readJson
import identitychaining.core.service.MetadataService
import identitychaining.testkit.TestValues.*

class AuthorizationServerMetadataSuite extends FunSuite {

  private val metadata = MetadataService.authorizationServerMetadata(
    aIssuer,
    aTokenEndpoint,
    List(GrantType.TokenExchange),
    List(ClientAuthMethod.PrivateKeyJwt),
    Some(aJwksUri)
  )

  private def read(json: String): Either[String, AuthorizationServerMetadata] = readJson(json.getBytes(UTF_8))

  test("the URLs are written as plain strings and read back") {
    val json = writeToString(metadata)
    assert(json.contains(s""""jwks_uri":"$aJwksUri""""), json)
    assertEquals(read(json), Right(metadata))
  }

  test("a document with a bad URL is refused when read") {
    val json = writeToString(metadata)
    assert(read(json.replace(aJwksUri, "http://as.a.example/jwks")).isLeft)
    assert(read(json.replace(aTokenEndpoint, "not a url")).isLeft)
  }
}
