package identitychaining.core.http

import com.nimbusds.jose.jwk.JWKSet
import java.nio.charset.StandardCharsets
import scala.concurrent.duration.FiniteDuration

/** What the responses of an AS's endpoints have in common, whichever HTTP library sends them. */
private[identitychaining] object EndpointResponses {

  /** RFC 6749 section 5.1: token responses MUST NOT be cached. Pragma is for HTTP/1.0 caches. */
  val NoStore: List[(String, String)] = List("Cache-Control" -> "no-store", "Pragma" -> "no-cache")

  /** The realm of the `WWW-Authenticate: Basic` challenge. */
  val BasicRealm: String = "token endpoint"

  /** The body of the health routes, with no detail an outsider could use. */
  val HealthUp: String = """{"status":"UP"}"""

  /** The body of the readiness route while the server is about to stop, sent with status 503. */
  val HealthDraining: String = """{"status":"DRAINING"}"""

  val LivePath: String  = "/health/live"
  val ReadyPath: String = "/health/ready"

  /** RFC 9110 section 10.2.3: whole seconds, rounded up so the client never comes back early. */
  def retryAfterSeconds(d: FiniteDuration): Long = math.max(1L, (d.toMillis + 999) / 1000)

  /** The JWK Set as served: public keys only. */
  def jwkSetBody(keys: JWKSet): Array[Byte] = keys.toPublicJWKSet.toString(true).getBytes(StandardCharsets.UTF_8)
}
