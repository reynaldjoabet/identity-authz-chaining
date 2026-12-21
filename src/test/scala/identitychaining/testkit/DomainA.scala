package identitychaining.testkit

import cats.effect.IO
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}

import identitychaining.IdentityChaining
import identitychaining.exchange.*
import identitychaining.keys.{KeyResolver, KeySource}
import identitychaining.model.*
import identitychaining.oauth.*
import identitychaining.testkit.TestValues.*

/** The AS of domain A, wired as in production, with `client-a` registered and domain B as its partner. */
object DomainA {

  val exchangeConfig: TokenExchangeConfig = TokenExchangeConfig(aIssuer, aTokenEndpoint)

  val partnerB: PartnerDomain = PartnerDomain(
    domainB,
    bIssuer,
    resources = Set(bAsResource),
    audiences = Set(Audience("b.example")),
    forwardClaims = Set(ExtraClaimName("email"))
  )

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

  def exchangeForm(token: SubjectToken, extra: (String, String)*): Form =
    Form.of(
      (List(
        "grant_type"         -> IdentityChaining.TokenExchangeGrantType,
        "subject_token"      -> token.value,
        "subject_token_type" -> IdentityChaining.AccessTokenType
      ) ++ extra)*
    )
}
