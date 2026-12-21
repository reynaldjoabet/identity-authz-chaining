package identitychaining.testkit

import cats.effect.IO
import cats.syntax.all.*
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.{Curve, ECKey, JWK, JWKSet}
import com.nimbusds.jose.{JOSEObjectType, JWSAlgorithm, JWSHeader}
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import java.time.Instant
import java.util.{Date, UUID}
import munit.Assertions.*

import identitychaining.IdentityChaining
import identitychaining.exchange.*
import identitychaining.jwt.SigningKey
import identitychaining.keys.{KeyResolver, KeySource}
import identitychaining.model.*
import identitychaining.oauth.*
import identitychaining.redemption.*

/** The RFC's running example: a user of domain A (`johndoe@a.example`) whose client calls an API in domain B. */
object Fixtures {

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

  // ---- Domain A --------------------------------------------------------------------------------------------------

  val exchangeConfig: TokenExchangeConfig = TokenExchangeConfig(aIssuer, aTokenEndpoint)

  val partnerB: PartnerDomain = PartnerDomain(
    domainB,
    bIssuer,
    resources = Set(bAsResource),
    audiences = Set(Audience("b.example")),
    forwardClaims = Set(ExtraClaimName("email"))
  )

  def clientsAt(issuer: IssuerId, tokenEndpoint: HttpsUrl, extra: RegisteredClient*): IO[ClientAuthenticator[IO]] =
    ReplayGuard.inMemory[IO].map { replay =>
      valid(
        RegisteredClients.of[IO](
          ClientAuthConfig(issuer, tokenEndpoint),
          RegisteredClient(clientId, ClientCredential.Secret(clientSecret.hash)) :: extra.toList,
          KeyResolver.static[IO],
          replay
        )
      )
    }

  def exchangeEndpoint(
      config: TokenExchangeConfig = exchangeConfig,
      partners: List[PartnerDomain] = List(partnerB),
      transcription: GrantTranscription[IO] = GrantTranscription.forwardConfigured[IO],
      requireSameClient: Boolean = true
  ): IO[TokenExchangeEndpoint[IO]] =
    clientsAt(aIssuer, aTokenEndpoint).map { clients =>
      new TokenExchangeEndpoint[IO](
        config,
        clients,
        valid(PartnerDomains.of(partners)),
        new SelfIssuedAccessTokens[IO](
          aIssuer,
          KeySource.Static(jwks(aKey)),
          KeyResolver.static[IO],
          requireSameClient = requireSameClient
        ),
        transcription,
        new JwtGrantIssuer[IO](config, signingKey(aKey))
      )
    }

  /** An access token A's AS issued to `client-a` for the user (RFC 9068). */
  def accessToken(
      now: Instant = Instant.now(),
      client: String = clientId,
      scope: String = "read write",
      key: ECKey = aKey,
      typ: String = "at+jwt",
      lifetimeSeconds: Long = 3600,
      issuer: String = aIssuer
  ): SubjectToken =
    valid(
      SubjectToken.either(
        sign(
          key,
          Some(typ),
          new JWTClaimsSet.Builder()
            .issuer(issuer)
            .subject(user)
            .audience("https://api.a.example/")
            .claim("client_id", client)
            .claim("scope", scope)
            .claim("email", "johndoe@a.example")
            .claim("employee_number", "4711")
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(lifetimeSeconds)))
            .jwtID(UUID.randomUUID().toString)
            .build()
        )
      )
    )

  def basic: Option[BasicCredentials] = Some(BasicCredentials(clientId, clientSecret.value))

  def exchangeForm(token: SubjectToken, extra: (String, String)*): Form =
    Form.of(
      (List(
        "grant_type"         -> IdentityChaining.TokenExchangeGrantType,
        "subject_token"      -> token.value,
        "subject_token_type" -> IdentityChaining.AccessTokenType
      ) ++ extra)*
    )

  // ---- Domain B --------------------------------------------------------------------------------------------------

  val redemptionConfig: RedemptionConfig = RedemptionConfig(bIssuer, bTokenEndpoint)

  val trustedA: TrustedDomain =
    TrustedDomain(domainA, aIssuer, KeySource.Static(jwks(aKey)), copyClaims = Set(ExtraClaimName("email")))

  def redemptionEndpoint(
      config: RedemptionConfig = redemptionConfig,
      domains: List[TrustedDomain] = List(trustedA),
      subjects: SubjectMapper[IO] = SubjectMapper.namespaced[IO],
      keys: KeyResolver[IO] = KeyResolver.static[IO]
  ): IO[RedemptionEndpoint[IO]] =
    (clientsAt(bIssuer, bTokenEndpoint), ReplayGuard.inMemory[IO]).mapN { (clients, replay) =>
      (
        new RedemptionEndpoint[IO](
          config,
          clients,
          new GrantValidator[IO](config, valid(TrustedDomains.of(domains)), keys, replay),
          subjects,
          AccessPolicy.domainLimits[IO],
          new JwtAccessTokenIssuer[IO](config, signingKey(bKey))
        )
      )
    }

  /** A valid grant's claims, to tweak in negative tests. */
  def grantClaims(now: Instant = Instant.now()): JWTClaimsSet.Builder =
    new JWTClaimsSet.Builder()
      .issuer(aIssuer)
      .subject(user)
      .audience(bIssuer)
      .issueTime(Date.from(now))
      .expirationTime(Date.from(now.plusSeconds(60)))
      .jwtID(UUID.randomUUID().toString)

  def sign(key: ECKey, typ: Option[String], claims: JWTClaimsSet): String = {
    val base  = new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(key.getKeyID)
    val typed = typ.fold(base)(t => base.`type`(new JOSEObjectType(t)))
    val jwt   = new SignedJWT(typed.build(), claims)
    jwt.sign(new ECDSASigner(key))
    jwt.serialize()
  }

  def grant(claims: JWTClaimsSet = grantClaims().build(), key: ECKey = aKey, typ: Option[String] = None): String =
    sign(key, typ, claims)

  def redeemForm(assertion: String, extra: (String, String)*): Form =
    Form.of((List("grant_type" -> IdentityChaining.JwtBearerGrantType, "assertion" -> assertion) ++ extra)*)

  // ---- Results ---------------------------------------------------------------------------------------------------

  def errorOf(result: Either[OAuthError, TokenResponse], code: String): OAuthError =
    result match {
      case Left(e)  => assertEquals(e.error.value, code, e.description); e
      case Right(t) => fail(s"expected $code, got a token with scope ${t.scope}")
    }

  def expectError(result: Either[OAuthError, TokenResponse], code: String): Unit = {
    val _ = errorOf(result, code)
  }

  def tokenOf(result: Either[OAuthError, TokenResponse]): TokenResponse =
    result match {
      case Right(t) => t
      case Left(e)  => fail(s"expected a token, got ${e.error.value}: ${e.description}")
    }

  def claimsOf(token: IssuedToken): (JWSHeader, JWTClaimsSet) = {
    val jwt = SignedJWT.parse(token.value)
    (jwt.getHeader, jwt.getJWTClaimsSet)
  }
}
