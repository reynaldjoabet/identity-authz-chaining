package identitychaining.testkit

import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.{GrantType, TokenRequestForm}
import identitychaining.tokenexchange.config.TokenExchangeConfig
import identitychaining.tokenexchange.domain.TargetDomain
import identitychaining.testkit.TestValues.*

/** The AS of domain A, with domain B as its target: its settings, and the tokens and requests a test sends it. */
object DomainA {

  val tokenExchangeConfig: TokenExchangeConfig = TokenExchangeConfig(aIssuer, aTokenEndpoint)

  val targetB: TargetDomain = TargetDomain(
    domainB,
    bIssuer,
    resources = Set(bAsResource),
    audiences = Set(Audience("b.example")),
    forwardClaims = Set(ExtraClaimName("email"))
  )

  /** An access token A's AS issued to `client-a` for the user (RFC 9068). A claim set to null is left out. */
  def accessToken(
      now: Instant = Instant.now(),
      client: String = clientId,
      scope: Option[String] = Some("read write"),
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
          JWTClaimsSet
            .Builder()
            .issuer(issuer)
            .subject(user)
            .audience("https://api.a.example/")
            .claim("client_id", client)
            .claim("scope", scope.orNull)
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
