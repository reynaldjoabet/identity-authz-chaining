package identitychaining.core.service

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.Date
import munit.FunSuite
import scala.concurrent.duration.*

import identitychaining.core.domain.jwt.{TimeClaims, TimeClaimsError}
import identitychaining.testkit.TestValues.*

class JwtServiceSuite extends FunSuite {

  private val now  = Instant.parse("2026-12-22T12:00:00Z")
  private val skew = 30.seconds

  private def claims(exp: Option[Long], iat: Option[Long] = None, nbf: Option[Long] = None): JWTClaimsSet = {
    val b = new JWTClaimsSet.Builder()
    exp.foreach(s => b.expirationTime(Date.from(now.plusSeconds(s))))
    iat.foreach(s => b.issueTime(Date.from(now.plusSeconds(s))))
    nbf.foreach(s => b.notBeforeTime(Date.from(now.plusSeconds(s))))
    b.build()
  }

  test("checkTimes accepts a current JWT and returns exp and iat") {
    assertEquals(
      JwtService.checkTimes(claims(exp = Some(60), iat = Some(-10)), now, skew),
      Right(TimeClaims(now.plusSeconds(60), Some(now.minusSeconds(10))))
    )
  }

  test("checkTimes allows the clock skew, and no more") {
    assert(JwtService.checkTimes(claims(exp = Some(-20)), now, skew).isRight)
    assert(JwtService.checkTimes(claims(exp = Some(60), iat = Some(20), nbf = Some(20)), now, skew).isRight)
    assertEquals(JwtService.checkTimes(claims(exp = Some(-40)), now, skew), Left(TimeClaimsError.Expired))
  }

  test("checkTimes refuses a missing exp, and iat or nbf in the future") {
    assertEquals(JwtService.checkTimes(claims(exp = None), now, skew), Left(TimeClaimsError.MissingExpiry))
    assertEquals(
      JwtService.checkTimes(claims(exp = Some(600), iat = Some(60)), now, skew),
      Left(TimeClaimsError.IssuedInFuture)
    )
    assertEquals(
      JwtService.checkTimes(claims(exp = Some(600), nbf = Some(60)), now, skew),
      Left(TimeClaimsError.NotYetValid)
    )
  }

  test("sign puts the key's kid and the typ in the header, and the keys verify it") {
    val key    = ecKey("sign-1")
    val signed = JwtService.sign(signingKey(key), new JOSEObjectType("at+jwt"), claims(exp = Some(60)))
    val parsed = JwtService.parse(signed, 16384).map(_._1)
    assertEquals(parsed.map(_.getHeader.getKeyID), Right("sign-1"))
    assertEquals(parsed.map(_.getHeader.getType.getType), Right("at+jwt"))
    assertEquals(parsed.map(JwtService.verify(_, jwks(key))), Right(Some(true)))
  }

  test("extraClaims leaves out the claims the AS sets itself, and nulls") {
    val c = new JWTClaimsSet.Builder().subject("alice").claim("email", "a@example.com").claim("nothing", null).build()
    assertEquals(JwtService.extraClaims(c).keySet.map(n => n: String), Set("email"))
  }
}
