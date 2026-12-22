package identitychaining.zio.http.server

import java.net.URLDecoder
import java.nio.charset.Charset
import scala.util.Try

import identitychaining.core.domain.oauth.TokenRequestForm

/** Decodes an `application/x-www-form-urlencoded` body.
  *
  * Every value of a repeated parameter is kept, because RFC 6749 section 3.2 has them refused: zio-http's own decoder
  * joins them, which would hide the repetition from [[identitychaining.core.domain.oauth.TokenRequestForm.optional]].
  * Only `&` separates parameters; `;` is part of a value.
  */
private[http] object FormBody {

  /** None if a percent escape is broken. */
  def decode(body: String, charset: Charset): Option[TokenRequestForm] =
    Try {
      body
        .split('&')
        .toList
        .filter(_.nonEmpty)
        .map { pair =>
          val (name, value) = pair.span(_ != '=')
          (URLDecoder.decode(name, charset), URLDecoder.decode(value.drop(1), charset))
        }
    }.toOption.map(TokenRequestForm.of(_*))
}
