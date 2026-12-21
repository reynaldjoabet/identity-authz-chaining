package identitychaining.testkit

import cats.effect.IO
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, JWKSet}
import com.nimbusds.jose.{JOSEObjectType, JWSAlgorithm, JWSHeader}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import munit.Assertions.*

import identitychaining.config.ClientAuthenticationConfig
import identitychaining.model.*
import identitychaining.model.clientauth.{RegisteredClient, RegisteredCredential}
import identitychaining.model.jwt.SigningKey
import identitychaining.model.oauth.BasicCredentials
import identitychaining.repository.ClientRepository
import identitychaining.service.clientauth.{ClientAuthenticationService, RegisteredClientAuthenticationService}
import identitychaining.service.jwt.ReplayProtectionService
import identitychaining.service.keys.KeyResolutionService

/** The RFC's running example: a user of domain A (`johndoe@a.example`) whose client calls an API in domain B. The hosts
  * and the key id are the RFC's.
  */
object TestValues {

  /** A value known only at run time, such as a URL (its constraint parses it with java.net.URI). */
  def valid[A](result: Either[String, A]): A = result.fold(e => fail(e), identity)

  val aIssuer: IssuerId        = valid(IssuerId.either("https://as.a.example/auth"))
  val aTokenEndpoint: HttpsUrl = valid(HttpsUrl.either("https://as.a.example/auth/token"))
  val aJwksUri: HttpsUrl       = valid(HttpsUrl.either("https://as.a.example/auth/jwks"))
  val bIssuer: IssuerId        = valid(IssuerId.either("https://as.b.example/auth"))
  val bTokenEndpoint: HttpsUrl = valid(HttpsUrl.either("https://as.b.example/auth/token"))
  val bJwksUri: HttpsUrl       = valid(HttpsUrl.either("https://as.b.example/auth/jwks"))
  val bAsResource: ResourceUri = valid(ResourceUri.either("https://as.b.example/auth"))
  val bApi: ResourceUri        = valid(ResourceUri.either("https://api.b.example/"))

  val user: Subject              = Subject("johndoe@a.example")
  val clientId: ClientId         = ClientId("client-a")
  val clientSecret: ClientSecret = valid(ClientSecret.either("2YotnFZFEjr1zCsicMWpAA"))
  val otherClient: ClientId      = ClientId("client-other")
  val domainA: DomainId          = DomainId("a")
  val domainB: DomainId          = DomainId("b")

  // The RFC's example key id (Figure 4).
  val aKey: ECKey        = ecKey("2813308004")
  val bKey: ECKey        = ecKey("b-1")
  val strangerKey: ECKey = ecKey("2813308004")

  inline def scopes(inline a: String): Set[Scope]                   = Set(Scope(a))
  inline def scopes(inline a: String, inline b: String): Set[Scope] = Set(Scope(a), Scope(b))

  def ecKey(kid: String): ECKey = new ECKeyGenerator(Curve.P_256).keyID(kid).generate()

  def jwks(key: JWK): VerificationKeys = valid(VerificationKeys.either(new JWKSet(key.toPublicJWK)))

  def signingKey(key: JWK): SigningKey = valid(SigningKey.from(key))

  def clientsAt(
      issuer: IssuerId,
      tokenEndpoint: HttpsUrl,
      extra: RegisteredClient*
  ): IO[ClientAuthenticationService[IO]] =
    ReplayProtectionService.inMemory[IO].map { replay =>
      val repository = valid(
        ClientRepository.inMemory[IO](
          RegisteredClient(clientId, RegisteredCredential.Secret(clientSecret.hash)) :: extra.toList
        )
      )
      new RegisteredClientAuthenticationService[IO](
        ClientAuthenticationConfig(issuer, tokenEndpoint),
        repository,
        KeyResolutionService.static[IO],
        replay
      )
    }

  def basic: Option[BasicCredentials] = Some(BasicCredentials(clientId, clientSecret.value))

  def sign(key: ECKey, typ: Option[String], claims: JWTClaimsSet): String = {
    val base  = new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(key.getKeyID)
    val typed = typ.fold(base)(t => base.`type`(new JOSEObjectType(t)))
    val jwt   = new SignedJWT(typed.build(), claims)
    jwt.sign(new ECDSASigner(key))
    jwt.serialize()
  }

  /** The header and claims of a JWT in compact form. */
  def claimsOf(compact: String): (JWSHeader, JWTClaimsSet) = {
    val jwt = SignedJWT.parse(compact)
    (jwt.getHeader, jwt.getJWTClaimsSet)
  }
}
