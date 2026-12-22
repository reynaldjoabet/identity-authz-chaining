package identitychaining.authorizationserver.config

import com.nimbusds.jose.jwk.JWK
import scala.jdk.CollectionConverters.*

import identitychaining.clientauth.domain.{RegisteredClient, RegisteredCredential}
import identitychaining.core.domain.*
import identitychaining.core.domain.jwt.SigningKey
import identitychaining.core.domain.keys.KeySource
import identitychaining.core.http.OutgoingAddresses

/** What a configuration that can be read must still not have in production: the keys and the client secret in
  * `deploy/local`. They are published with the source code, so whoever has them can issue tokens as this server, forge
  * the grants of a domain it trusts, or act as its client.
  *
  * Keys fetched from another party are not known yet when the server starts, so they are not checked.
  */
object DeploymentRules {

  /** The key ids and SHA-256 thumbprints (RFC 7638) of the keys in `deploy/local`. A key is recognised by its
    * thumbprint, whatever its `kid`.
    */
  private[config] val DevelopmentKeys: Map[String, String] = Map(
    "vBzXBvbA3gyCpSTwpyycC8l51mTMhpO-obQyTVf9Sxk" -> "dev-a-1",
    "cG9peyx_hWmKp6tj5PnIowgRhVx8ozJafjS_62hyBUI" -> "dev-b-1"
  )

  private[config] val DevelopmentSecret: String = "dev-secret-client-a"

  /** Every reason not to start, in one line that names the settings but repeats no secret. */
  def check(environment: Environment, signingKey: SigningKey, registrations: Registrations): Either[String, Unit] =
    environment match {
      case Environment.Development => Right(())
      case Environment.Production  =>
        val found = signingKeyProblem(signingKey) ++ registrations.trustedDomains.flatMap(d =>
          keyProblems(s"trusted domain ${d.id}", d.keys)
        ) ++ registrations.clients.flatMap(clientProblems)
        Either.cond(
          found.isEmpty,
          (),
          s"${found.mkString("; ")}. These values are public (deploy/local); ENVIRONMENT=development allows them, on a " +
            "developer's machine only"
        )
    }

  /** What an operator should know the server was told to allow, each in one line for the log. */
  def warnings(environment: Environment, addresses: OutgoingAddresses): List[String] = {
    val development = environment match {
      case Environment.Development => List("ENVIRONMENT=development: the public keys of deploy/local are accepted")
      case Environment.Production  => Nil
    }
    val network = addresses match {
      case OutgoingAddresses.PublicOnly             => Nil
      case OutgoingAddresses.PrivateNetworksAllowed =>
        List("ALLOW_PRIVATE_NETWORKS=true: keys may be fetched from addresses in private networks")
      case OutgoingAddresses.Unrestricted => List("Keys may be fetched from any address, this server's own included")
    }
    development ++ network
  }

  private def signingKeyProblem(key: SigningKey): List[String] =
    developmentKey(key.jwk).map(id => s"SIGNING_KEY: is the development key $id").toList

  private def clientProblems(client: RegisteredClient): List[String] = client.credential match {
    case RegisteredCredential.Secret(hash, _) =>
      if (ClientSecret.either(DevelopmentSecret).exists(hash.matches))
        List(s"REGISTRATIONS_FILE: client ${client.id}: secret_sha256 is of the development secret")
      else Nil
    case RegisteredCredential.PrivateKeyJwt(keys) => keyProblems(s"client ${client.id}", keys)
  }

  private def keyProblems(owner: String, source: KeySource): List[String] = source match {
    case KeySource.Static(keys) =>
      keys.getKeys.asScala.toList
        .flatMap(developmentKey)
        .map(id => s"REGISTRATIONS_FILE: $owner: keys has the development key $id")
    case KeySource.Remote(_) => Nil
  }

  private def developmentKey(key: JWK): Option[String] =
    DevelopmentKeys.get(key.computeThumbprint().toString)
}
