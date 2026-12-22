package identitychaining.authorizationserver.config

import com.nimbusds.jose.jwk.JWK
import scala.util.Try

import identitychaining.core.domain.jwt.SigningKey

/** The `SIGNING_KEY` setting: a private key as a JWK in JSON, with a `kid`. */
object SigningKeySetting {

  /** The error never repeats the value, which is a secret. */
  def parse(json: String): Either[String, SigningKey] =
    Try(JWK.parse(json)).toEither.left.map(_ => "Should be a JWK as JSON").flatMap(SigningKey.from)
}
