package identitychaining.client

import cats.effect.{Async, Clock}
import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jwt.JWTClaimsSet
import java.net.{URI, URLEncoder}
import java.nio.charset.StandardCharsets
import java.util.{Base64, Date, UUID}
import org.http4s.client.Client
import org.http4s.headers.Authorization
import org.http4s.{AuthScheme, Credentials, Method, UrlForm}
import scala.concurrent.duration.*
import scala.util.Try

import identitychaining.IdentityChaining
import identitychaining.http.HttpFetch
import identitychaining.jwt.SigningKey
import identitychaining.keys.KeyResolver
import identitychaining.model.*

/** How this client authenticates to an AS. */
enum ClientCredentials derives CanEqual {

  /** Sends no client credentials and no `client_id`. */
  case Anonymous

  /** A public client: sends `client_id` only. */
  case Public(id: ClientId)

  /** `client_secret_basic` (RFC 6749 section 2.3.1). */
  case SecretBasic(id: ClientId, secret: ClientSecret)

  /** `private_key_jwt` (RFC 7523 section 2.2): a fresh assertion per request, with the AS's issuer as its only `aud`
    * (RFC 10070) and `typ` `client-authentication+jwt`.
    */
  case PrivateKeyJwt(id: ClientId, key: SigningKey)
}

/** An AS as a client needs it: its issuer, for client assertions, and its token endpoint. */
final case class AuthorizationServer(issuer: IssuerId, tokenEndpoint: HttpsUrl)

/** The JWT grant from domain A's AS (RFC 10092 section 2.3.3). */
final case class JwtGrant(assertion: Assertion, expiresIn: Option[Long], scope: Option[Set[Scope]])

/** The access token from domain B's AS (RFC 10092 section 2.4.3). */
final case class AccessToken(token: IssuedToken, tokenType: String, expiresIn: Option[Long], scope: Option[Set[Scope]])

enum ChainingClientError derives CanEqual {

  /** The request could not be made or the response not read: network, timeout, size. */
  case Transport(reason: String)

  /** The AS answered with an OAuth error (RFC 6749 section 5.2). */
  case OAuth(status: Int, error: String, description: Option[String])

  /** The AS answered, but not as the specs say it must. */
  case InvalidResponse(reason: String)
}

/** The client side of RFC 10092: find B's AS, exchange a token at A's AS for a JWT grant, and redeem the grant at B's
  * AS for an access token.
  *
  * Redirects are not followed unless the given http4s client does so.
  */
final class ChainingClient[F[_]: Async](
    client: Client[F],
    maxBodyBytes: ByteLimit = ByteLimit(256 * 1024),
    timeout: PositiveDuration = PositiveDuration(10, SECONDS),
    assertionLifetime: PositiveDuration = PositiveDuration(60, SECONDS)
) {
  import ChainingClientError.*

  private val http = new HttpFetch[F](client, maxBodyBytes, timeout)

  /** The ASes a protected resource names in its metadata (RFC 9728 section 3; RFC 10092 section 2.2, first option). The
    * metadata's `resource` MUST be the identifier asked for (RFC 9728 section 3.3).
    */
  def authorizationServers(resource: HttpsUrl): F[Either[ChainingClientError, List[IssuerId]]] =
    ChainingClient.protectedResourceMetadataUrl(resource) match {
      case Left(e)    => InvalidResponse(e).asLeft[List[IssuerId]].pure[F]
      case Right(url) =>
        http.get(url).map {
          _.leftMap(Transport(_)).flatMap { body =>
            for {
              md      <- ProtectedResourceMetadata.parse(body).leftMap(e => InvalidResponse(s"resource metadata: $e"))
              _       <- Either.cond(md.resource == resource, (), InvalidResponse(s"metadata is for ${md.resource}"))
              servers <- md.authorizationServers
                .getOrElse(Nil)
                .traverse(s => IssuerId.either(s).leftMap(e => InvalidResponse(s"authorization server $s: $e")))
            } yield servers
          }
        }
    }

  /** An AS's token endpoint from its RFC 8414 metadata, whose `issuer` MUST be the one asked for (section 3.3). */
  def authorizationServer(issuer: IssuerId): F[Either[ChainingClientError, AuthorizationServer]] =
    http.get(KeyResolver.rfc8414MetadataUrl(issuer)).map {
      _.leftMap(Transport(_)).flatMap { body =>
        for {
          md  <- IssuerMetadata.parse(body).leftMap(e => InvalidResponse(s"issuer metadata: $e"))
          _   <- Either.cond(md.issuer == issuer, (), InvalidResponse(s"metadata issuer ${md.issuer} is not $issuer"))
          raw <- md.tokenEndpoint.toRight(InvalidResponse("metadata has no token_endpoint"))
          te  <- HttpsUrl.either(raw).leftMap(e => InvalidResponse(s"token_endpoint $raw: $e"))
        } yield AuthorizationServer(issuer, te)
      }
    }

  /** Step 2 of RFC 10092 section 2.1: exchange the `subject_token` at domain A's AS for a JWT grant for B.
    *
    * @param resource
    *   B's AS by URI; at least one of `resource` and `audience` is needed (section 2.3.1)
    * @param audience
    *   B's AS by a name A's AS knows
    */
  def exchange(
      domainA: AuthorizationServer,
      credentials: ClientCredentials,
      subjectToken: SubjectToken,
      subjectTokenType: TokenTypeId,
      resource: Option[ResourceUri],
      audience: Option[Audience],
      scope: Option[Set[Scope]] = None
  ): F[Either[ChainingClientError, JwtGrant]] =
    if (resource.isEmpty && audience.isEmpty)
      InvalidResponse("resource or audience is required").asLeft[JwtGrant].pure[F]
    else {
      val params = List(
        "grant_type"           -> IdentityChaining.TokenExchangeGrantType,
        "subject_token"        -> subjectToken.value,
        "subject_token_type"   -> (subjectTokenType: String),
        "requested_token_type" -> IdentityChaining.JwtTokenType
      ) ++ resource.map(r => "resource" -> (r: String)) ++ audience.map(a => "audience" -> (a: String)) ++
        scope.map(s => "scope" -> Scope.render(s))
      post(domainA, credentials, params).map(_.flatMap { body =>
        for {
          _ <- Either.cond(
            body.issuedTokenType.contains(IdentityChaining.JwtTokenType),
            (),
            InvalidResponse(s"issued_token_type is ${body.issuedTokenType.getOrElse("(none)")}, not a JWT")
          )
          grant <- Assertion.either(body.accessToken).leftMap(e => InvalidResponse(s"grant: $e"))
          scope <- scopeOf(body)
        } yield JwtGrant(grant, body.expiresIn, scope)
      })
    }

  /** Step 5 of RFC 10092 section 2.1: present the grant to domain B's AS with the `jwt-bearer` grant (section 2.4.1).
    */
  def redeem(
      domainB: AuthorizationServer,
      credentials: ClientCredentials,
      grant: JwtGrant,
      scope: Option[Set[Scope]] = None,
      resource: Option[ResourceUri] = None
  ): F[Either[ChainingClientError, AccessToken]] = {
    val params = List("grant_type" -> IdentityChaining.JwtBearerGrantType, "assertion" -> grant.assertion.value) ++
      scope.map(s => "scope" -> Scope.render(s)) ++ resource.map(r => "resource" -> (r: String))
    post(domainB, credentials, params).map(_.flatMap { body =>
      for {
        token <- IssuedToken.either(body.accessToken).leftMap(e => InvalidResponse(s"access_token: $e"))
        scope <- scopeOf(body)
      } yield AccessToken(token, body.tokenType, body.expiresIn, scope)
    })
  }

  private def scopeOf(body: ChainingClient.TokenBody): Either[ChainingClientError, Option[Set[Scope]]] =
    body.scope.traverse(Scope.parse).leftMap(e => InvalidResponse(s"scope: $e"))

  private def post(
      as: AuthorizationServer,
      credentials: ClientCredentials,
      params: List[(String, String)]
  ): F[Either[ChainingClientError, ChainingClient.TokenBody]] =
    authParams(as, credentials).flatMap { case (extra, header) =>
      val form = UrlForm((params ++ extra)*)
      http
        .request(as.tokenEndpoint, Method.POST, r => header.fold(r)(h => r.putHeaders(h)).withEntity(form))
        .map(_.leftMap(Transport(_)).flatMap { case (status, body) => ChainingClient.readTokenResponse(status, body) })
    }

  private def authParams(
      as: AuthorizationServer,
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
        Clock[F].realTimeInstant.map { now =>
          val claims = new JWTClaimsSet.Builder()
            .issuer(id)
            .subject(id)
            .audience(as.issuer)
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusMillis(assertionLifetime.toMillis)))
            .jwtID(UUID.randomUUID().toString)
            .build()
          val assertion = key.sign(new JOSEObjectType("client-authentication+jwt"), claims)
          (
            List(
              "client_assertion_type" -> IdentityChaining.JwtClientAssertionType,
              "client_assertion"      -> assertion.value
            ),
            None
          )
        }
    }
}

object ChainingClient {

  /** RFC 9728 section 3.1: the well-known segment goes between the host and the resource's path. */
  private[identitychaining] def protectedResourceMetadataUrl(resource: HttpsUrl): Either[String, HttpsUrl] =
    Try(new URI(resource)).toEither.leftMap(_.getMessage).flatMap { u =>
      if (u.getRawQuery != null) Left("resource identifiers with a query are not supported")
      else {
        val path = Option(u.getRawPath).filterNot(p => p.isEmpty || p == "/").getOrElse("")
        HttpsUrl.either(s"https://${u.getRawAuthority}/.well-known/oauth-protected-resource$path")
      }
    }

  /** Any token response, successful (RFC 6749 section 5.1, RFC 8693 section 2.2.1) or not (section 5.2). */
  private[client] final case class TokenBody(
      accessToken: String,
      tokenType: String,
      issuedTokenType: Option[String] = None,
      expiresIn: Option[Long] = None,
      scope: Option[String] = None
  )

  private final case class ErrorBody(error: String, errorDescription: Option[String] = None)

  private given JsonValueCodec[TokenBody] =
    JsonCodecMaker.make(CodecMakerConfig.withFieldNameMapper(JsonCodecMaker.enforce_snake_case))
  private given JsonValueCodec[ErrorBody] =
    JsonCodecMaker.make(CodecMakerConfig.withFieldNameMapper(JsonCodecMaker.enforce_snake_case))

  private[client] def readTokenResponse(status: Int, body: Array[Byte]): Either[ChainingClientError, TokenBody] =
    if (status == 200)
      Json.read[TokenBody](body).leftMap(e => ChainingClientError.InvalidResponse(s"token response: $e"))
    else
      Json.read[ErrorBody](body) match {
        case Right(e) => Left(ChainingClientError.OAuth(status, e.error, e.errorDescription))
        case Left(_)  => Left(ChainingClientError.InvalidResponse(s"token endpoint returned $status"))
      }
}
