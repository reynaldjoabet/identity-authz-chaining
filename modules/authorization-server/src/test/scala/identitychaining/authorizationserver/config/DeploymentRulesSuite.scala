package identitychaining.authorizationserver.config

import com.nimbusds.jose.jwk.JWK
import java.nio.charset.StandardCharsets.UTF_8
import munit.FunSuite

import identitychaining.core.domain.jwt.SigningKey
import identitychaining.core.http.OutgoingAddresses
import identitychaining.testkit.TestValues.*

/** Against the real files of `deploy/local`, which the build puts on the test classpath. */
class DeploymentRulesSuite extends FunSuite {

  private def read(path: String): String = {
    val in = Option(getClass.getResourceAsStream(path)).getOrElse(fail(s"$path is not on the classpath"))
    try String(in.readAllBytes(), UTF_8)
    finally in.close()
  }

  private def localKey(domain: String): SigningKey = {
    val line = read(s"/$domain/app.env").linesIterator.find(_.startsWith("SIGNING_KEY="))
    valid(SigningKeySetting.parse(line.getOrElse(fail(s"no SIGNING_KEY for $domain")).stripPrefix("SIGNING_KEY=")))
  }

  private def local(domain: String): Registrations = valid(Registrations.parse(read(s"/$domain/registrations.json")))

  private val none = Registrations(Nil, Nil, Nil)

  private def problems(key: SigningKey, registrations: Registrations): String =
    DeploymentRules.check(Environment.Production, key, registrations).left.getOrElse("")

  test("production refuses every key of deploy/local, whatever its kid") {
    List("domain-a", "domain-b").foreach { domain =>
      val key = localKey(domain)
      assert(problems(key, none).startsWith(s"SIGNING_KEY: is the development key ${key.keyId}"), domain)
    }
    val fields = localKey("domain-a").jwk.toJSONObject
    fields.put("kid", "prod-1"): Unit
    assert(problems(valid(SigningKey.from(JWK.parse(fields))), none).contains("development key dev-a-1"))
  }

  test("production names every problem of the local configuration at once, with no key or secret") {
    val key   = localKey("domain-b")
    val error = problems(key, local("domain-b"))
    List(
      "SIGNING_KEY: is the development key dev-b-1",
      "REGISTRATIONS_FILE: trusted domain a: keys has the development key dev-a-1",
      "REGISTRATIONS_FILE: client client-a: secret_sha256 is of the development secret"
    ).foreach(expected => assert(error.contains(expected), error))
    assert(!error.contains("\n"), error)
    assert(!error.contains(DeploymentRules.DevelopmentSecret), error)
    assert(!error.contains(key.jwk.toECKey.getD.toString), "repeats the private key")
  }

  test("a client that signs with a development key is refused too") {
    val client =
      s"""{"clients": [{"client_id": "c", "keys": {"jwks": {"keys": [${localKey("domain-a").publicJwk}]}}}]}"""
    assert(
      problems(signingKey(aKey), valid(Registrations.parse(client)))
        .contains("REGISTRATIONS_FILE: client c: keys has the development key dev-a-1")
    )
  }

  test("production accepts keys of its own, and development the local ones") {
    assertEquals(DeploymentRules.check(Environment.Production, signingKey(aKey), none), Right(()))
    assertEquals(
      DeploymentRules.check(Environment.Development, localKey("domain-b"), local("domain-b")),
      Right(())
    )
  }

  test("what is deliberately allowed is worth a warning") {
    assertEquals(DeploymentRules.warnings(Environment.Production, OutgoingAddresses.PublicOnly), Nil)
    assertEquals(
      DeploymentRules
        .warnings(Environment.Development, OutgoingAddresses.PrivateNetworksAllowed)
        .map(_.takeWhile(_ != ':')),
      List("ENVIRONMENT=development", "ALLOW_PRIVATE_NETWORKS=true")
    )
  }

  test("the whole shutdown has a limit, longer for a longer drain") {
    assertEquals(ShutdownLimit.from(Map.empty).toSeconds, 28L)
    assertEquals(ShutdownLimit.from(Map("SHUTDOWN_DRAIN_SECONDS" -> "60")).toSeconds, 83L)
    assertEquals(ShutdownLimit.from(Map("SHUTDOWN_DRAIN_SECONDS" -> "soon")).toSeconds, 28L)
  }

  test("the settings are read strictly") {
    assertEquals(Environment.parse("development"), Right(Environment.Development))
    assert(Environment.parse("Production").isLeft)
    assertEquals(OutgoingAddressesSetting.parse("true"), Right(OutgoingAddresses.PrivateNetworksAllowed))
    assert(OutgoingAddressesSetting.parse("yes").isLeft)
    assertEquals(ShutdownDrainSetting.parse("0").map(_.toSeconds), Right(0L))
    List("-1", "301", "5s", "").foreach(s => assert(ShutdownDrainSetting.parse(s).isLeft, s))
    assertEquals(TokenRequestLimitSetting.parse("10").map(n => n: Int), Right(10))
    List("0", "-1", "many").foreach(s => assert(TokenRequestLimitSetting.parse(s).isLeft, s))
    assertEquals(ShutdownDrainSetting.parse("5").map(_.toSeconds), Right(ShutdownDrainSetting.Default.toSeconds))
  }
}
