package identitychaining.core.keyfetch

import com.nimbusds.jose.jwk.JWKSet
import java.nio.charset.StandardCharsets
import scala.util.Try

import identitychaining.core.domain.*
import identitychaining.core.domain.metadata.IssuerMetadata

/** Reads the documents another party publishes its keys with. */
private[identitychaining] object KeyDocuments {

  /** The metadata `issuer` MUST be identical to the expected issuer id (RFC 8414 section 3.3). */
  def jwksUriFromMetadata(issuer: IssuerId, body: Array[Byte]): Either[String, HttpsUrl] =
    for {
      metadata <- IssuerMetadata.parse(body).left.map(e => s"issuer metadata does not parse: $e")
      _        <- Either.cond(metadata.issuer == issuer, (), s"metadata issuer ${metadata.issuer} differs from $issuer")
      raw      <- metadata.jwksUri.toRight("issuer metadata has no jwks_uri")
      url      <- HttpsUrl.either(raw).left.map(e => s"jwks_uri $raw: $e")
    } yield url

  /** The keys of a JWK Set that are strong enough to use, and how many were not. */
  def parseJwks(url: HttpsUrl, body: Array[Byte]): Either[String, (keys: VerificationKeys, weak: Int)] =
    for {
      set <- Try(JWKSet.parse(String(body, StandardCharsets.UTF_8))).toEither.left
        .map(e => s"JWK Set at $url does not parse: ${e.getMessage}")
      keys <- VerificationKeys.dropWeak(set).left.map(e => s"JWK Set at $url: $e")
    } yield (keys = keys, weak = set.getKeys.size - keys.getKeys.size)
}
