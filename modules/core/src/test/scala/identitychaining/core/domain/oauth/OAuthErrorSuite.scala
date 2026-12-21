package identitychaining.core.domain.oauth

import com.github.plokhotnyuk.jsoniter_scala.core.*
import munit.FunSuite

import identitychaining.core.json.readJson

class OAuthErrorSuite extends FunSuite {

  private def read(json: String): Either[String, OAuthError] =
    readJson[OAuthError](json.getBytes("UTF-8"))

  test("written: error and error_description, with the characters RFC 6749 section 5.2 forbids as '?'") {
    val json = writeToString(OAuthError.invalidRequest("bad \"scope\"\n"))
    assertEquals(json, """{"error":"invalid_request","error_description":"bad ?scope??"}""")
  }

  test("status, Retry-After and the Basic challenge are not in the body") {
    val json = writeToString(OAuthError.invalidClient("no", usedBasic = true))
    assertEquals(json, """{"error":"invalid_client","error_description":"no"}""")
  }

  test("read: a code this library does not send is kept; description and uri are optional") {
    assertEquals(read("""{"error":"access_denied"}"""), Right(OAuthError(OAuthErrorCode("access_denied"), None)))
    val full = read(
      """{"error":"invalid_grant","error_description":"expired","error_uri":"https://as.b.example/errors","x":1}"""
    )
    assertEquals(full.map(_.description), Right(Some("expired")))
    assertEquals(full.map(_.uri.map(u => u: String)), Right(Some("https://as.b.example/errors")))
  }

  test("read: error_uri that is not https and null values count as absent") {
    assertEquals(
      read("""{"error":"invalid_grant","error_description":null,"error_uri":"http://as.b.example/errors"}"""),
      Right(OAuthError(OAuthErrorCode.InvalidGrant, None))
    )
  }

  test("read: a missing or malformed error is refused") {
    assert(read("""{"error_description":"x"}""").left.exists(_.contains("missing required field \"error\"")))
    assert(read("""{"error":"bad\"code"}""").left.exists(_.contains("error code: Should be 1*NQSCHAR")))
  }
}
