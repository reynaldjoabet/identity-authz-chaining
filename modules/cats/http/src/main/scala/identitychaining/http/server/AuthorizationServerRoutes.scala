package identitychaining.http.server

import cats.effect.Concurrent
import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.nimbusds.jose.jwk.JWKSet
import fs2.Chunk
import org.http4s.headers.{`Content-Type`, `Retry-After`, `WWW-Authenticate`}
import org.http4s.{
  Challenge,
  Charset,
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

import identitychaining.core.domain.*
import identitychaining.core.domain.metadata.AuthorizationServerMetadata
import identitychaining.core.domain.oauth.{OAuthError, TokenRequestForm}
import identitychaining.core.http.{EndpointPaths, EndpointResponses}
import identitychaining.core.service.GrantTypeService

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

  /** @param jwks
    *   the public keys served at `jwks_uri`
    * @param maxBodyBytes
    *   the largest token request body read; a larger one is refused with 413 before it is read in full
    */
  def apply[F[_]: Concurrent](
      handlers: List[GrantTypeService[F]],
      metadata: AuthorizationServerMetadata,
      jwks: Option[JWKSet] = None,
      maxBodyBytes: ByteLimit = ByteLimit(64 * 1024)
  ): Either[String, HttpRoutes[F]] =
    EndpointPaths.from(metadata, handlers.map(_.grantType), servesJwks = jwks.isDefined).map { paths =>
      val byType       = handlers.map(h => h.grantType.value -> h).toMap
      val metadataBody = writeToArray(metadata)
      val jwksBody     = jwks.map(EndpointResponses.jwkSetBody)
      HttpRoutes.of[F] {
        case req if req.method == Method.POST && req.pathInfo.renderString == paths.token =>
          token(req, byType, maxBodyBytes)
        case req if req.method == Method.GET && req.pathInfo.renderString == paths.metadata =>
          json[F](Status.Ok, metadataBody, MediaType.application.json).pure[F]
        case req if req.method == Method.GET && paths.jwks.contains(req.pathInfo.renderString) =>
          json[F](Status.Ok, jwksBody.getOrElse(Array.emptyByteArray), jwkSetType).pure[F]
      }
    }

  private val jwkSetType = MediaType("application", "jwk-set+json")

  private def token[F[_]: Concurrent](
      req: Request[F],
      handlers: Map[String, GrantTypeService[F]],
      maxBodyBytes: Int
  ): F[Response[F]] =
    // RFC 6749 section 3.2: the parameters are sent as application/x-www-form-urlencoded.
    if (!req.contentType.exists(_.mediaType == MediaType.application.`x-www-form-urlencoded`))
      error[F](OAuthError.invalidRequest("body must be application/x-www-form-urlencoded")).pure[F]
    else
      BasicAuthorization.credentials(req) match {
        case Left(e)      => error[F](e).pure[F]
        case Right(basic) =>
          req.body.take(maxBodyBytes + 1L).compile.to(Array).flatMap { bytes =>
            if (bytes.length > maxBodyBytes)
              error[F](OAuthError.invalidRequest("request body is too large").copy(status = 413)).pure[F]
            else {
              val charset = req.charset.getOrElse(Charset.`UTF-8`)
              UrlForm.decodeString(charset)(String(bytes, charset.nioCharset)) match {
                case Left(_)    => error[F](OAuthError.invalidRequest("body is not a valid form")).pure[F]
                case Right(raw) =>
                  val form = TokenRequestForm(raw.values.view.mapValues(_.toList).toMap)
                  form.required("grant_type").flatMap { g =>
                    handlers.get(g).toRight(OAuthError.unsupportedGrantType(s"unsupported grant_type $g"))
                  } match {
                    case Left(e)        => error[F](e).pure[F]
                    case Right(handler) =>
                      handler.handle(basic, form).map {
                        case Right(t) => success[F](writeToArray(t)(using handler.responseCodec))
                        case Left(e)  => error[F](e)
                      }
                  }
              }
            }
          }
      }

  private val noStore = Headers(EndpointResponses.NoStore)

  private def json[F[_]](status: Status, body: Array[Byte], mediaType: MediaType): Response[F] =
    Response[F](status)
      .withEntity(body)(using EntityEncoder.simple[F, Array[Byte]]()(Chunk.array(_)))
      .withContentType(`Content-Type`(mediaType))

  private def success[F[_]](body: Array[Byte]): Response[F] =
    json[F](Status.Ok, body, MediaType.application.json)
      .putHeaders(noStore)

  private def error[F[_]](e: OAuthError): Response[F] = {
    val status   = Status.fromInt(e.status).getOrElse(Status.BadRequest)
    val response = json[F](status, writeToArray(e), MediaType.application.json)
      .putHeaders(noStore)
    val retried = e.retryAfter.fold(response) { d =>
      response.putHeaders(`Retry-After`.unsafeFromLong(EndpointResponses.retryAfterSeconds(d)))
    }
    if (e.basicChallenge) retried.putHeaders(`WWW-Authenticate`(Challenge("Basic", EndpointResponses.BasicRealm)))
    else retried
  }
}
