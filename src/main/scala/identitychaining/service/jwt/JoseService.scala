package identitychaining.service.jwt

import com.nimbusds.jose.crypto.{ECDSAVerifier, RSASSAVerifier}
import com.nimbusds.jose.jwk.{ECKey, JWK, JWKMatcher, JWKSelector, RSAKey}
import com.nimbusds.jose.JWSVerifier
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import scala.jdk.CollectionConverters.*
import scala.util.Try

import identitychaining.model.*

private[identitychaining] object JoseService {

  /** True if one of the keys selected by the header (`alg`, `kid` and the like) verifies the signature; None if no key
    * is selected. The selector only filters the configured set: it never fetches or trusts key material named in the
    * header (RFC 8725 sections 3.8 and 3.10).
    */
  def verify(jwt: SignedJWT, keys: VerificationKeys): Option[Boolean] = {
    val candidates = Option(JWKMatcher.forJWSHeader(jwt.getHeader)) match {
      case None          => Nil
      case Some(matcher) => new JWKSelector(matcher).select(keys).asScala.toList
    }
    if (candidates.isEmpty) None
    else Some(candidates.exists(k => verifier(k).exists(v => Try(jwt.verify(v)).getOrElse(false))))
  }

  private def verifier(key: JWK): Option[JWSVerifier] =
    key match {
      case k: ECKey  => Try(new ECDSAVerifier(k.toPublicJWK)).toOption
      case k: RSAKey => Try(new RSASSAVerifier(k.toPublicJWK)).toOption
      case _         => None
    }

  def parse(compact: String, maxBytes: Int): Either[String, (SignedJWT, JWTClaimsSet)] =
    if (compact.length > maxBytes) Left("too large")
    else
      for {
        jwt    <- Try(SignedJWT.parse(compact)).toEither.left.map(e => s"not a signed JWT: ${e.getMessage}")
        claims <- Try(jwt.getJWTClaimsSet).toEither.left.map(e => s"bad claims set: ${e.getMessage}")
      } yield (jwt, claims)

  def stringClaim(c: JWTClaimsSet, name: String): Either[String, Option[String]] =
    Try(Option(c.getStringClaim(name))).toEither.left.map(_ => s"$name must be a string")

  def audiences(c: JWTClaimsSet): List[String] = Option(c.getAudience).map(_.asScala.toList).getOrElse(Nil)
}
