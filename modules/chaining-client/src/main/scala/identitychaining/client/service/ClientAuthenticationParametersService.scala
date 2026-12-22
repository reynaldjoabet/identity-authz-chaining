package identitychaining.client.service

import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jwt.JWTClaimsSet
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.{Base64, Date, UUID}
import org.http4s.headers.Authorization
import org.http4s.{AuthScheme, Credentials}

import identitychaining.client.domain.{ClientCredentials, RemoteAuthorizationServer}
import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.ClientAuthMethod
import identitychaining.core.service.JwtService

/** What a token request carries to authenticate the client: form parameters, an `Authorization` header, or neither. */
private[client] final class ClientAuthenticationParametersService[F[_]: Sync](assertionLifetime: PositiveDuration) {

  def of(
      as: RemoteAuthorizationServer,
      credentials: ClientCredentials
  ): F[(List[(String, String)], Option[Authorization])] =
    credentials match {
      case ClientCredentials.Anonymous               => (Nil, None).pure[F]
      case ClientCredentials.Public(id)              => (List("client_id" -> (id: String)), None).pure[F]
      case ClientCredentials.SecretBasic(id, secret) =>
        // RFC 6749 section 2.3.1: form-urlencode each part before Basic encoding.
        def enc(s: String) = URLEncoder.encode(s, StandardCharsets.UTF_8)
        val token          =
          Base64.getEncoder.encodeToString(s"${enc(id)}:${enc(secret.value)}".getBytes(StandardCharsets.UTF_8))
        (Nil, Some(Authorization(Credentials.Token(AuthScheme.Basic, token)))).pure[F]
      case ClientCredentials.PrivateKeyJwt(id, key) =>
        // RFC 7523 section 3 with RFC 10070: iss = sub = client id, the AS's issuer as the only aud.
        Clock[F].realTimeInstant.map { now =>
          val claims = JWTClaimsSet
            .Builder()
            .issuer(id)
            .subject(id)
            .audience(as.issuer)
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusMillis(assertionLifetime.toMillis)))
            .jwtID(UUID.randomUUID().toString)
            .build()
          val assertion = JwtService.sign(key, JOSEObjectType("client-authentication+jwt"), claims)
          (
            List(
              "client_assertion_type" -> ClientAuthMethod.JwtClientAssertionType,
              "client_assertion"      -> assertion
            ),
            None
          )
        }
    }
}
