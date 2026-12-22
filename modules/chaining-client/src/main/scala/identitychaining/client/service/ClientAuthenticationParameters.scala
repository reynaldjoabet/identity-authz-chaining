package identitychaining.client.service

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jwt.JWTClaimsSet
import java.time.Instant
import java.util.{Date, UUID}

import identitychaining.client.domain.{ClientCredentials, RemoteAuthorizationServer}
import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.{BasicCredentials, ClientAuthMethod}
import identitychaining.core.service.JwtService

/** What a token request carries to authenticate the client: form parameters, Basic credentials, or neither. */
private[identitychaining] final case class ClientAuthenticationParameters(
    form: List[(String, String)] = Nil,
    basic: Option[BasicCredentials] = None
)

private[identitychaining] object ClientAuthenticationParameters {

  /** Not a pure function for `private_key_jwt`: every call signs a new assertion with a new `jti`. */
  def of(
      as: RemoteAuthorizationServer,
      credentials: ClientCredentials,
      assertionLifetime: PositiveDuration,
      now: Instant
  ): ClientAuthenticationParameters =
    credentials match {
      case ClientCredentials.Anonymous               => ClientAuthenticationParameters()
      case ClientCredentials.Public(id)              => ClientAuthenticationParameters(form = List("client_id" -> id))
      case ClientCredentials.SecretBasic(id, secret) =>
        ClientAuthenticationParameters(basic = Some(BasicCredentials(id, secret.value)))
      case ClientCredentials.PrivateKeyJwt(id, key) =>
        // RFC 7523 section 3 with RFC 10070: iss = sub = client id, the AS's issuer as the only aud.
        val claims = JWTClaimsSet
          .Builder()
          .issuer(id)
          .subject(id)
          .audience(as.issuer)
          .issueTime(Date.from(now))
          .expirationTime(Date.from(now.plusMillis(assertionLifetime.toMillis)))
          .jwtID(UUID.randomUUID().toString)
          .build()
        ClientAuthenticationParameters(form =
          List(
            "client_assertion_type" -> ClientAuthMethod.JwtClientAssertionType,
            "client_assertion"      -> JwtService.sign(key, JOSEObjectType("client-authentication+jwt"), claims)
          )
        )
    }
}
