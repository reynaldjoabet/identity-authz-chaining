package identitychaining.jwt

import com.nimbusds.jose.crypto.impl.ECDSA
import com.nimbusds.jose.crypto.{ECDSASigner, ECDSAVerifier, RSASSASigner, RSASSAVerifier}
import com.nimbusds.jose.jwk.{ECKey, JWK, JWKMatcher, JWKSelector, RSAKey}
import com.nimbusds.jose.{JOSEObjectType, JWSAlgorithm, JWSHeader, JWSSigner, JWSVerifier}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import java.util.Locale
import scala.jdk.CollectionConverters.*
import scala.util.Try

import identitychaining.model.{IssuedToken, VerificationKeys}

/** What the `typ` header of a JWT must say (RFC 8725 section 3.11). */
enum ExpectedType derives CanEqual {

  /** No `typ`, or the generic `JWT`. Every explicit type is refused, so a JWT made for something else (an access token,
    * a WAG, an ID-JAG) is not accepted here. RFC 10092 defines no type for its grant, so this is the default.
    */
  case Untyped

  /** Exactly this type, e.g. one a profile of RFC 10092 defines. Compared as RFC 7515 section 4.1.9 says. */
  case Explicit(value: String)

  def accepts(header: JWSHeader): Boolean = {
    val found = Option(header.getType).map(t => Jose.normalizeType(t.getType))
    this match {
      case Untyped         => found.forall(_ == Jose.normalizeType("JWT"))
      case Explicit(value) => found.contains(Jose.normalizeType(value))
    }
  }

  /** The `typ` to put on a JWT that this expectation accepts. */
  def headerValue: JOSEObjectType = this match {
    case Untyped         => JOSEObjectType.JWT
    case Explicit(value) => new JOSEObjectType(value)
  }
}

/** A private key this AS signs with: EC (ES256/384/512) or RSA (RS256, at least 2048 bits). It must have a `kid`, so
  * that verifiers can pick the key from a set.
  */
final class SigningKey private (val jwk: JWK, val algorithm: JWSAlgorithm, signer: JWSSigner) {

  def keyId: String = jwk.getKeyID

  /** The public half, for a JWK Set others fetch. */
  def publicJwk: JWK = jwk.toPublicJWK

  /** Signs and serializes. The signer is thread-safe. */
  def sign(typ: JOSEObjectType, claims: JWTClaimsSet): IssuedToken = {
    val jwt = new SignedJWT(new JWSHeader.Builder(algorithm).`type`(typ).keyID(keyId).build(), claims)
    jwt.sign(signer)
    IssuedToken.signed(jwt.serialize())
  }

  override def toString: String = s"SigningKey($keyId, $algorithm)"
}

object SigningKey {
  def from(jwk: JWK): Either[String, SigningKey] =
    for {
      _   <- Either.cond(Option(jwk.getKeyID).exists(_.nonEmpty), (), "signing key needs a kid")
      _   <- Either.cond(jwk.isPrivate, (), "signing key must be a private key")
      key <- jwk match {
        case ec: ECKey =>
          Try(new SigningKey(ec, ECDSA.resolveAlgorithm(ec.getCurve), new ECDSASigner(ec))).toEither.left.map(e =>
            s"EC signing key: ${e.getMessage}"
          )
        case rsa: RSAKey =>
          if (rsa.getModulus.decodeToBigInteger.bitLength < VerificationKeys.MinRsaBits)
            Left(s"RSA signing key must have at least ${VerificationKeys.MinRsaBits} bits")
          else
            Try(new SigningKey(rsa, JWSAlgorithm.RS256, new RSASSASigner(rsa))).toEither.left.map(e =>
              s"RSA signing key: ${e.getMessage}"
            )
        case other => Left(s"unsupported signing key type ${other.getKeyType}")
      }
    } yield key
}

private[identitychaining] object Jose {

  /** RFC 7515 section 4.1.9: case-insensitive, and "application/" may be left out. */
  def normalizeType(t: String): String = {
    val lower = t.toLowerCase(Locale.ROOT)
    if (lower.contains("/")) lower else s"application/$lower"
  }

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
