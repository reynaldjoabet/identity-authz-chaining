package identitychaining.http

import cats.effect.Concurrent
import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*
import com.nimbusds.jose.jwk.JWKSet
import fs2.Chunk
import java.net.{URI, URLDecoder}
import java.nio.charset.StandardCharsets
import java.util.Base64
import org.http4s.headers.{`Content-Type`, `Retry-After`, `WWW-Authenticate`, Authorization}
import org.http4s.{
  AuthScheme,
  Challenge,
  Charset,
  Credentials,
  EntityEncoder,
  Headers,
  HttpRoutes,
  MediaType,
  Method,
  Request,
  Response,
  Status,
  UrlForm
}
import org.typelevel.ci.CIString
import scala.util.Try

import identitychaining.metadata.AuthorizationServerMetadata
import identitychaining.model.*
import identitychaining.oauth.*

/** The token endpoint, the metadata and the JWK Set of an AS, at the URLs its metadata advertises:
  *
  *   - `POST` the path of `token_endpoint`: dispatched by `grant_type` to the handlers;
  *   - `GET /.well-known/oauth-authorization-server` followed by the issuer's path (RFC 8414 section 3);
  *   - `GET` the path of `jwks_uri`, if there is one.
  *
  * Mount them at the root of the host. Serve them over TLS: the token request and response both carry bearer
  * credentials (RFC 6749 section 1.6).
  */
object AuthorizationServerRoutes {

  private given CanEqual[Method, Method]       = CanEqual.derived
  private given CanEqual[MediaType, MediaType] = CanEqual.derived
  private given CanEqual[CIString, CIString]   = CanEqual.derived

  /** @param jwks
    *   the public keys served at `jwks_uri`
    * @param maxBodyBytes
    *   the largest token request body read; a larger one is refused with 413 before it is read in full
    */
  def apply[F[_]: Concurrent](
      handlers: List[GrantHandler[F]],
      metadata: AuthorizationServerMetadata,
      jwks: Option[JWKSet] = None,
      maxBodyBytes: ByteLimit = ByteLimit(64 * 1024)
  ): Either[String, HttpRoutes[F]] =
    for {
      _ <- Either.cond(handlers.nonEmpty, (), "no grant handler")
      byType = handlers.map(h => h.grantType -> h).toMap
      _         <- Either.cond(byType.sizeIs == handlers.size, (), "two handlers for one grant_type")
      tokenPath <- pathOf(metadata.tokenEndpoint)
      jwksPath  <- metadata.jwksUri.traverse(pathOf)
      _         <- Either.cond(jwks.isDefined == jwksPath.isDefined, (), "jwks and the metadata's jwks_uri go together")
      issuerPath <- pathOf(metadata.issuer).map(p => if (p == "/") "" else p)
    } yield {
      val metadataPath = s"/.well-known/oauth-authorization-server$issuerPath"
      val metadataBody = writeToArray(metadata)
      val jwksBody     = jwks.map(_.toPublicJWKSet.toString(true).getBytes(StandardCharsets.UTF_8))
      HttpRoutes.of[F] {
        case req if req.method == Method.POST && req.pathInfo.renderString == tokenPath =>
          token(req, byType, maxBodyBytes)
        case req if req.method == Method.GET && req.pathInfo.renderString == metadataPath =>
          json[F](Status.Ok, metadataBody, MediaType.application.json).pure[F]
        case req if req.method == Method.GET && jwksPath.contains(req.pathInfo.renderString) =>
          json[F](Status.Ok, jwksBody.getOrElse(Array.emptyByteArray), jwkSetType).pure[F]
      }
    }

  private val jwkSetType = new MediaType("application", "jwk-set+json")

  private def pathOf(url: String): Either[String, String] =
    Try(new URI(url)).toEither
      .leftMap(e => s"$url: ${e.getMessage}")
      .map(u => Option(u.getRawPath).filter(_.nonEmpty).getOrElse("/"))

  private def token[F[_]: Concurrent](
      req: Request[F],
      handlers: Map[String, GrantHandler[F]],
      maxBodyBytes: Int
  ): F[Response[F]] =
    // RFC 6749 section 3.2: the parameters are sent as application/x-www-form-urlencoded.
    if (!req.contentType.exists(_.mediaType == MediaType.application.`x-www-form-urlencoded`))
      error[F](OAuthError.invalidRequest("body must be application/x-www-form-urlencoded")).pure[F]
    else
      basicOf(req) match {
        case Left(e)      => error[F](e).pure[F]
        case Right(basic) =>
          req.body.take(maxBodyBytes + 1L).compile.to(Array).flatMap { bytes =>
            if (bytes.length > maxBodyBytes)
              error[F](OAuthError.invalidRequest("request body is too large").copy(status = 413)).pure[F]
            else {
              val charset = req.charset.getOrElse(Charset.`UTF-8`)
              UrlForm.decodeString(charset)(new String(bytes, charset.nioCharset)) match {
                case Left(_)    => error[F](OAuthError.invalidRequest("body is not a valid form")).pure[F]
                case Right(raw) =>
                  val form = Form(raw.values.view.mapValues(_.toList).toMap)
                  form.required("grant_type").flatMap { g =>
                    handlers.get(g).toRight(OAuthError.unsupportedGrantType(s"unsupported grant_type $g"))
                  } match {
                    case Left(e)        => error[F](e).pure[F]
                    case Right(handler) =>
                      handler.handle(basic, form).map {
                        case Right(t) => success[F](t)
                        case Left(e)  => error[F](e)
                      }
                  }
              }
            }
          }
      }

  /** RFC 6749 section 2.3.1: the id and secret are form-urlencoded before they are put in the header. */
  private def basicOf[F[_]](req: Request[F]): Either[OAuthError, Option[BasicCredentials]] =
    req.headers.get[Authorization].map(_.credentials) match {
      case None                                                                   => Right(None)
      case Some(Credentials.Token(scheme, token68)) if scheme == AuthScheme.Basic =>
        val decoded = for {
          raw <- Try(new String(Base64.getDecoder.decode(token68), StandardCharsets.UTF_8)).toOption
          colon = raw.indexOf(':')
          if colon > 0
          id     <- Try(URLDecoder.decode(raw.take(colon), StandardCharsets.UTF_8)).toOption
          secret <- Try(URLDecoder.decode(raw.drop(colon + 1), StandardCharsets.UTF_8)).toOption
        } yield BasicCredentials(id, secret)
        decoded.map(Some(_)).toRight(OAuthError.invalidClient("malformed Basic credentials", usedBasic = true))
      case Some(_) => Left(OAuthError.invalidClient("unsupported Authorization scheme", usedBasic = false))
    }

  // RFC 6749 section 5.1: token responses MUST NOT be cached. Pragma is for HTTP/1.0 caches.
  private val noStore = Headers("Cache-Control" -> "no-store", "Pragma" -> "no-cache")

  private def json[F[_]](status: Status, body: Array[Byte], mediaType: MediaType): Response[F] =
    Response[F](status)
      .withEntity(body)(using EntityEncoder.simple[F, Array[Byte]]()(Chunk.array(_)))
      .withContentType(`Content-Type`(mediaType))

  private def success[F[_]](t: TokenResponse): Response[F] =
    json[F](Status.Ok, writeToArray(TokenBody.from(t)), MediaType.application.json).putHeaders(noStore)

  private def error[F[_]](e: OAuthError): Response[F] = {
    val status   = Status.fromInt(e.status).getOrElse(Status.BadRequest)
    val response = json[F](status, writeToArray(ErrorBody.from(e)), MediaType.application.json).putHeaders(noStore)
    // RFC 9110 section 10.2.3: whole seconds, rounded up so the client never comes back early.
    val retried = e.retryAfter.fold(response) { d =>
      response.putHeaders(`Retry-After`.unsafeFromLong(math.max(1L, (d.toMillis + 999) / 1000)))
    }
    if (e.basicChallenge) retried.putHeaders(`WWW-Authenticate`(Challenge("Basic", "token endpoint")))
    else retried
  }

  /** A successful token response as it is sent (RFC 6749 section 5.1, RFC 8693 section 2.2.1). */
  private final case class TokenBody(
      accessToken: String,
      issuedTokenType: Option[String],
      tokenType: String,
      expiresIn: Long,
      scope: Option[String]
  )

  private object TokenBody {
    given codec: JsonValueCodec[TokenBody] =
      JsonCodecMaker.make(CodecMakerConfig.withFieldNameMapper(JsonCodecMaker.enforce_snake_case))

    def from(t: TokenResponse): TokenBody =
      TokenBody(
        t.accessToken.value,
        t.issuedTokenType.map(t => t: String),
        t.tokenType,
        t.expiresIn,
        t.scope.map(Scope.render)
      )
  }

  /** An error response as it is sent (RFC 6749 section 5.2). */
  private final case class ErrorBody(error: String, errorDescription: String, errorUri: Option[String])

  private object ErrorBody {
    given codec: JsonValueCodec[ErrorBody] =
      JsonCodecMaker.make(CodecMakerConfig.withFieldNameMapper(JsonCodecMaker.enforce_snake_case))

    def from(e: OAuthError): ErrorBody =
      ErrorBody(e.error.value, allowedChars(e.description), e.uri.map(u => u: String))

    /** RFC 6749 section 5.2: `error_description` MUST NOT include characters outside %x20-21 / %x23-5B / %x5D-7E. A
      * description can quote the request, so the others, `"` and `\\` included, are written as '?'.
      */
    private def allowedChars(s: String): String =
      s.map(c => if (c >= 0x20 && c <= 0x7e && c != '"' && c != '\\') c else '?')
  }
}
