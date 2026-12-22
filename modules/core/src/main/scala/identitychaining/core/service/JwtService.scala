package identitychaining.core.service

import com.nimbusds.jose.crypto.{ECDSAVerifier, RSASSAVerifier}
import com.nimbusds.jose.jwk.{ECKey, JWK, JWKMatcher, JWKSelector, RSAKey}
import com.nimbusds.jose.{JOSEObjectType, JWSHeader, JWSVerifier}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import java.time.Instant
import scala.concurrent.duration.FiniteDuration
import scala.jdk.CollectionConverters.*
import scala.util.Try

import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.{SigningKey, TimeClaims, TimeClaimsError}

private[identitychaining] object JwtService {

  /** Signs `claims` with `key` and serializes the JWT in compact form. The header carries the key's algorithm and
    * `kid`, and `typ`.
    */
  def sign(key: SigningKey, typ: JOSEObjectType, claims: JWTClaimsSet): String = {
    val jwt = SignedJWT(JWSHeader.Builder(key.algorithm).`type`(typ).keyID(key.keyId).build(), claims)
    jwt.sign(key.signer)
    jwt.serialize()
  }

  /** True if one of the keys selected by the header (`alg`, `kid` and the like) verifies the signature; None if no key
    * is selected. The selector only filters the configured set: it never fetches or trusts key material named in the
    * header (RFC 8725 sections 3.8 and 3.10).
    */
  def verify(jwt: SignedJWT, keys: VerificationKeys): Option[Boolean] = {
    val candidates = Option(JWKMatcher.forJWSHeader(jwt.getHeader)) match {
      case None          => Nil
      case Some(matcher) => JWKSelector(matcher).select(keys).asScala.toList
    }
    if (candidates.isEmpty) None
    else Some(candidates.exists(k => verifier(k).exists(v => Try(jwt.verify(v)).getOrElse(false))))
  }

  private def verifier(key: JWK): Option[JWSVerifier] =
    key match {
      case k: ECKey  => Try(ECDSAVerifier(k.toPublicJWK)).toOption
      case k: RSAKey => Try(RSASSAVerifier(k.toPublicJWK)).toOption
      case _         => None
    }

  def parse(compact: String, maxBytes: Int): Either[String, (jwt: SignedJWT, claims: JWTClaimsSet)] =
    if (compact.length > maxBytes) Left("too large")
    else
      for {
        jwt    <- Try(SignedJWT.parse(compact)).toEither.left.map(e => s"not a signed JWT: ${e.getMessage}")
        claims <- Try(jwt.getJWTClaimsSet).toEither.left.map(e => s"bad claims set: ${e.getMessage}")
      } yield (jwt = jwt, claims = claims)

  def stringClaim(c: JWTClaimsSet, name: String): Either[String, Option[String]] =
    Try(Option(c.getStringClaim(name))).toEither.left.map(_ => s"$name must be a string")

  def audiences(c: JWTClaimsSet): List[String] = Option(c.getAudience).map(_.asScala.toList).getOrElse(Nil)

  /** The time rules every JWT this library accepts must pass (RFC 7519 sections 4.1.4 to 4.1.6): `exp` is required and
    * not past, and `iat` and `nbf`, if present, are not in the future. Each allows `skew` for clocks that differ. Rules
    * of one kind of JWT, such as a lifetime cap, are its validator's.
    */
  def checkTimes(c: JWTClaimsSet, now: Instant, skew: FiniteDuration): Either[TimeClaimsError, TimeClaims] = {
    val latest = now.plusMillis(skew.toMillis)
    for {
      exp <- Option(c.getExpirationTime).map(_.toInstant).toRight(TimeClaimsError.MissingExpiry)
      _   <- Either.cond(now.isBefore(exp.plusMillis(skew.toMillis)), (), TimeClaimsError.Expired)
      iat = Option(c.getIssueTime).map(_.toInstant)
      _ <- Either.cond(iat.forall(!_.isAfter(latest)), (), TimeClaimsError.IssuedInFuture)
      _ <- Either.cond(
        Option(c.getNotBeforeTime).forall(!_.toInstant.isAfter(latest)),
        (),
        TimeClaimsError.NotYetValid
      )
    } yield TimeClaims(exp, iat)
  }

  /** The claims other than the registered ones and those this library reads, by name; null values are left out. */
  def extraClaims(c: JWTClaimsSet): Map[ExtraClaimName, AnyRef] =
    c.getClaims.asScala.toMap.flatMap { case (name, value) =>
      ExtraClaimName.option(name).flatMap(n => Option(value).map(n -> _))
    }
}
