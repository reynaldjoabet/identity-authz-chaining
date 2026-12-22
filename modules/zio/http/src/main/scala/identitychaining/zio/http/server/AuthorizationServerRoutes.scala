package identitychaining.zio.http.server

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.nimbusds.jose.jwk.JWKSet
import java.nio.charset.StandardCharsets.UTF_8
import zio.http.{Body, Handler, Header, Headers, MediaType, Method, Request, Response, Routes, Status, handler}
import zio.{Chunk, IO, UIO, ZIO}

import identitychaining.core.domain.*
import identitychaining.core.domain.metadata.AuthorizationServerMetadata
import identitychaining.core.domain.oauth.{OAuthError, TokenRequestForm}
import identitychaining.core.http.{EndpointPaths, EndpointResponses}
import identitychaining.zio.core.service.GrantTypeService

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

  private val FormMediaType = "application/x-www-form-urlencoded"

  /** @param jwks
    *   the public keys served at `jwks_uri`
    * @param maxBodyBytes
    *   the largest token request body accepted; a larger one is refused with 413. By default a zio-http server collects
    *   the whole body first and has a limit of its own (100 KiB). With `Server.Config.enableRequestStreaming` the rest
    *   of a body that is too large is not read.
    */
  def apply(
      handlers: List[GrantTypeService],
      metadata: AuthorizationServerMetadata,
      jwks: Option[JWKSet] = None,
      maxBodyBytes: ByteLimit = ByteLimit(64 * 1024)
  ): Either[String, Routes[Any, Nothing]] =
    EndpointPaths.from(metadata, handlers.map(_.grantType), servesJwks = jwks.isDefined).map { paths =>
      val byType   = handlers.map(h => h.grantType.value -> h).toMap
      val document = json(Status.Ok, writeToArray(metadata), MediaType.application.json)
      val keys     = paths.jwks.zip(jwks).map { (path, set) =>
        Method.GET / path -> Handler.succeed(json(Status.Ok, EndpointResponses.jwkSetBody(set), JwkSetMediaType))
      }
      Routes(
        Method.POST / paths.token   -> handler((request: Request) => token(request, byType, maxBodyBytes)),
        Method.GET / paths.metadata -> Handler.succeed(document)
      ) ++ Routes.fromIterable(keys)
    }

  private val JwkSetMediaType = MediaType("application", "jwk-set+json")

  private def token(
      request: Request,
      handlers: Map[String, GrantTypeService],
      maxBodyBytes: ByteLimit
  ): UIO[Response] =
    (for {
      // RFC 6749 section 3.2: the parameters are sent as application/x-www-form-urlencoded.
      _       <- ZIO.fail(OAuthError.invalidRequest(s"body must be $FormMediaType")).unless(isForm(request))
      basic   <- ZIO.fromEither(BasicAuthorization.credentials(request))
      form    <- readForm(request, maxBodyBytes)
      kind    <- ZIO.fromEither(form.required("grant_type"))
      service <- ZIO
        .fromOption(handlers.get(kind))
        .orElseFail(OAuthError.unsupportedGrantType(s"unsupported grant_type $kind"))
      response <- service.handle(basic, form)
    } yield json(
      Status.Ok,
      writeToArray(response)(using service.responseCodec),
      MediaType.application.json
    ).addHeaders(noStore)).catchAll(e => ZIO.succeed(error(e)))

  /** Reads the header itself: media types are case-insensitive (RFC 9110 section 8.3.1), and zio-http's parser is not.
    */
  private def isForm(request: Request): Boolean =
    request.headers.get("Content-Type").exists(_.takeWhile(_ != ';').trim.equalsIgnoreCase(FormMediaType))

  private def readForm(request: Request, maxBodyBytes: ByteLimit): IO[OAuthError, TokenRequestForm] =
    for {
      bytes <- request.body.asStream
        .take(maxBodyBytes + 1L)
        .runCollect
        .orElseFail(OAuthError.invalidRequest("body could not be read"))
      _ <- ZIO
        .fail(OAuthError.invalidRequest("request body is too large").copy(status = 413))
        .when(bytes.length > maxBodyBytes)
      charset = request.header(Header.ContentType).flatMap(_.charset).getOrElse(UTF_8)
      form <- ZIO
        .fromOption(FormBody.decode(String(bytes.toArray, charset), charset))
        .orElseFail(OAuthError.invalidRequest("body is not a valid form"))
    } yield form

  private val noStore = Headers.fromIterable(EndpointResponses.NoStore.map { case (name, value) =>
    Header.Custom(name, value)
  })

  private def error(e: OAuthError): Response = {
    val retryAfter = e.retryAfter.map { d =>
      Header.Custom("Retry-After", EndpointResponses.retryAfterSeconds(d).toString)
    }
    val challenge = Option.when(e.basicChallenge) {
      Header.Custom("WWW-Authenticate", s"""Basic realm="${EndpointResponses.BasicRealm}"""")
    }
    json(Status.fromInt(e.status), writeToArray(e), MediaType.application.json)
      .addHeaders(noStore ++ Headers.fromIterable(retryAfter ++ challenge))
  }

  private def json(status: Status, body: Array[Byte], mediaType: MediaType): Response =
    Response(status, Headers(Header.ContentType(mediaType)), Body.fromChunk(Chunk.fromArray(body)))
}
