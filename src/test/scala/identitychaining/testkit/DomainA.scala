package identitychaining.testkit

import cats.effect.IO
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}

import identitychaining.keys.{KeyResolver, KeySource}
import identitychaining.model.*
import identitychaining.oauth.*
import identitychaining.repository.{TargetDomain, TargetDomainRepository}
import identitychaining.tokenexchange.*
import identitychaining.testkit.TestValues.*

/** The AS of domain A, wired as in production, with `client-a` registered and domain B as its target. */
object DomainA {

  val tokenExchangeConfig: TokenExchangeConfig = TokenExchangeConfig(aIssuer, aTokenEndpoint)

  val targetB: TargetDomain = TargetDomain(
    domainB,
    bIssuer,
    resources = Set(bAsResource),
    audiences = Set(Audience("b.example")),
    forwardClaims = Set(ExtraClaimName("email"))
  )

  def tokenExchangeEndpoint(
      config: TokenExchangeConfig = tokenExchangeConfig,
      targets: List[TargetDomain] = List(targetB),
      transcription: ClaimsTranscription[IO] = ClaimsTranscription.forwardConfigured[IO],
      requireSameClient: Boolean = true
  ): IO[TokenExchangeEndpoint[IO]] =
    clientsAt(aIssuer, aTokenEndpoint).map { clients =>
      new TokenExchangeEndpoint[IO](
        config,
        clients,
        valid(TargetDomainRepository.inMemory[IO](targets)),
        new SelfIssuedAccessTokenValidator[IO](
          aIssuer,
          KeySource.Static(jwks(aKey)),
          KeyResolver.static[IO],
          requireSameClient = requireSameClient
        ),
        transcription,
        new JwtAuthorizationGrantIssuer[IO](config, signingKey(aKey))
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

  def tokenExchangeForm(token: SubjectToken, extra: (String, String)*): TokenRequestForm =
    TokenRequestForm.of(
      (List(
        "grant_type"         -> GrantType.TokenExchange.value,
        "subject_token"      -> token.value,
        "subject_token_type" -> TokenTypeId.AccessToken
      ) ++ extra)*
    )
}
