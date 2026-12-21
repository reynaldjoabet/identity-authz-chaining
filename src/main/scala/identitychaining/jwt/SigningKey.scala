package identitychaining.jwt

import com.nimbusds.jose.crypto.impl.ECDSA
import com.nimbusds.jose.crypto.{ECDSASigner, RSASSASigner}
import com.nimbusds.jose.jwk.{ECKey, JWK, RSAKey}
import com.nimbusds.jose.{JOSEObjectType, JWSAlgorithm, JWSHeader, JWSSigner}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import scala.util.Try

import identitychaining.model.{IssuedToken, VerificationKeys}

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
