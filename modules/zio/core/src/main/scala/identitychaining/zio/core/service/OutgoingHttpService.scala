package identitychaining.zio.core.service

import zio.IO

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.BasicCredentials

/** Requests to other parties: metadata documents, JWK Sets and token requests. A port, so the client's rules need no
  * HTTP library; `identitychaining.zio.http.client.ZioHttpOutgoingHttpService` is the adapter.
  *
  * Every failure to get an answer (network, timeout, a body over `maxBodyBytes`) comes back as a message in the error
  * channel. Redirects are not followed: one could move a request to a host the configuration never named.
  */
trait OutgoingHttpService {

  /** GETs a JSON document and returns its body. Any status but 200 is a failure. */
  def getJson(url: HttpsUrl, maxBodyBytes: ByteLimit, timeout: PositiveDuration): IO[String, Array[Byte]]

  /** POSTs a form and returns the status and the body whatever the status: an OAuth error is a 400 or 401 whose JSON
    * body the caller reads (RFC 6749 section 5.2).
    *
    * @param basic
    *   sent as `Authorization: Basic`, each part form-urlencoded first (RFC 6749 section 2.3.1)
    */
  def postForm(
      url: HttpsUrl,
      form: List[(String, String)],
      basic: Option[BasicCredentials],
      maxBodyBytes: ByteLimit,
      timeout: PositiveDuration
  ): IO[String, (Int, Array[Byte])]
}
