package identitychaining.client

import cats.data.EitherT
import cats.effect.{Async, Resource}
import cats.syntax.all.*
import fs2.io.net.Network
import org.http4s.client.Client
import org.http4s.{Method, UrlForm}

import identitychaining.http.{EmberClients, HttpFetch}
import identitychaining.model.*
import identitychaining.oauth.{GrantType, OAuthError, TokenResponse}

/** The client side of RFC 10092, for a client in domain A: find B's AS, exchange a token at A's AS for a JWT grant, and
  * present the grant at B's AS for an access token.
  *
  * [[chain]] does all three. [[exchange]] and [[requestAccessToken]] are the single steps, for callers that find B's AS
  * some other way.
  */
final class ChainingClient[F[_]: Async](config: ChainingClientConfig, client: Client[F]) {
  import ChainingClientError.*

  private type Result[A] = EitherT[F, ChainingClientError, A]

  private val http       = new HttpFetch[F](client, config.maxBodyBytes, config.timeout)
  private val clientAuth = new ClientAuthenticationParameters[F](config.assertionLifetime)

  /** How this client finds other ASes, with the same HTTP client and limits. */
  val discovery: Discovery[F] = new Discovery[F](client, config.maxBodyBytes, config.timeout)

  /** An access token for `resource` in domain B, for the user of `subjectToken` (RFC 10092 section 2.1).
    *
    * B's AS is the one `staticAuthorizationServers` lists for the resource, otherwise the first AS the resource's
    * metadata names that this client has credentials for. The grant names B's AS by its issuer as `resource`, and the
    * access token is asked for `resource`.
    */
  def chain(
      subjectToken: SubjectToken,
      resource: HttpsUrl,
      scope: Option[Set[Scope]] = None
  ): F[Either[ChainingClientError, TokenResponse.AccessToken]] = {
    val flow: Result[TokenResponse.AccessToken] = for {
      domainB <- authorizationServerFor(resource)
      target  <- EitherT.fromEither[F](resourceUri(domainB.issuer))
      grant   <- EitherT(exchange(subjectToken, config.subjectTokenType, Some(target), None, scope))
      api     <- EitherT.fromEither[F](resourceUri(resource))
      token   <- EitherT(requestAccessToken(domainB, grant.jwtAuthorizationGrant, scope, Some(api)))
    } yield token
    flow.value
  }

  /** Step 2 of RFC 10092 section 2.1: exchange the `subject_token` at domain A's AS for a JWT grant for B.
    *
    * @param resource
    *   B's AS by URI; at least one of `resource` and `audience` is needed (section 2.3.1)
    * @param audience
    *   B's AS by a name A's AS knows
    */
  def exchange(
      subjectToken: SubjectToken,
      subjectTokenType: TokenTypeId,
      resource: Option[ResourceUri],
      audience: Option[Audience],
      scope: Option[Set[Scope]] = None
  ): F[Either[ChainingClientError, TokenResponse.TokenExchange]] =
    if (resource.isEmpty && audience.isEmpty)
      NotConfigured("resource or audience is required").asLeft[TokenResponse.TokenExchange].pure[F]
    else {
      val params = List(
        "grant_type"           -> GrantType.TokenExchange.value,
        "subject_token"        -> subjectToken.value,
        "subject_token_type"   -> (subjectTokenType: String),
        "requested_token_type" -> TokenTypeId.Jwt
      ) ++ resource.map(r => "resource" -> (r: String)) ++ audience.map(a => "audience" -> (a: String)) ++
        scope.map(s => "scope" -> Scope.render(s))
      post(config.domainA, config.domainACredentials, params).map(_.flatMap {
        case exchanged: TokenResponse.TokenExchange => Right(exchanged)
        case _: TokenResponse.AccessToken           =>
          Left(
            InvalidResponse(s"issued_token_type is not ${TokenTypeId.Jwt}: A's AS issued no JWT authorization grant")
          )
      })
    }

  /** Step 5 of RFC 10092 section 2.1: the access token request (RFC 7523 section 2.1) that presents the JWT
    * authorization grant to domain B's AS (section 2.4.1), authenticating with the credentials `domainBCredentials`
    * holds for it.
    */
  def requestAccessToken(
      domainB: RemoteAuthorizationServer,
      jwtAuthorizationGrant: Assertion,
      scope: Option[Set[Scope]] = None,
      resource: Option[ResourceUri] = None
  ): F[Either[ChainingClientError, TokenResponse.AccessToken]] =
    config.domainBCredentials.get(domainB.issuer) match {
      case None => NotConfigured(s"no credentials for ${domainB.issuer}").asLeft[TokenResponse.AccessToken].pure[F]
      case Some(credentials) =>
        val params = List(
          "grant_type" -> GrantType.JwtBearer.value,
          "assertion"  -> jwtAuthorizationGrant.value
        ) ++ scope.map(s => "scope" -> Scope.render(s)) ++ resource.map(r => "resource" -> (r: String))
        post(domainB, credentials, params).map(_.flatMap {
          case issued: TokenResponse.AccessToken => Right(issued)
          case _: TokenResponse.TokenExchange    =>
            Left(InvalidResponse(s"B's AS answered with issued_token_type ${TokenTypeId.Jwt}, not an access token"))
        })
    }

  /** RFC 10092 section 2.2: the static mapping first, then the resource's RFC 9728 metadata. */
  private def authorizationServerFor(resource: HttpsUrl): Result[RemoteAuthorizationServer] =
    config.staticAuthorizationServers.get(resource) match {
      case Some(as) => EitherT.rightT[F, ChainingClientError](as)
      case None     =>
        EitherT(discovery.authorizationServers(resource)).flatMap { issuers =>
          issuers.find(config.domainBCredentials.contains) match {
            case Some(issuer) => EitherT(discovery.authorizationServer(issuer))
            case None         =>
              EitherT.leftT[F, RemoteAuthorizationServer](
                NotConfigured(
                  if (issuers.isEmpty) s"$resource names no authorization server"
                  else s"no credentials for any authorization server of $resource: ${issuers.mkString(", ")}"
                ): ChainingClientError
              )
          }
        }
    }

  private def resourceUri(url: String): Either[ChainingClientError, ResourceUri] =
    ResourceUri.either(url).leftMap(e => InvalidResponse(s"$url as a resource: $e"))

  private def post(
      as: RemoteAuthorizationServer,
      credentials: ClientCredentials,
      params: List[(String, String)]
  ): F[Either[ChainingClientError, TokenResponse]] =
    clientAuth.of(as, credentials).flatMap { case (extra, header) =>
      val form = UrlForm((params ++ extra)*)
      http
        .request(as.tokenEndpoint, Method.POST, r => header.fold(r)(h => r.putHeaders(h)).withEntity(form))
        .map(_.leftMap(Transport(_)).flatMap { case (status, body) => read(status, body) })
    }

  /** The token endpoint's answer: successful (RFC 6749 section 5.1) or not (section 5.2). */
  private def read(status: Int, body: Array[Byte]): Either[ChainingClientError, TokenResponse] =
    if (status == 200)
      Json.read[TokenResponse](body).leftMap(e => InvalidResponse(s"token response: $e"))
    else
      Json.read[OAuthError](body) match {
        case Right(e) => Left(ChainingClientError.OAuth(e.copy(status = status)))
        case Left(_)  => Left(InvalidResponse(s"token endpoint returned $status"))
      }
}

object ChainingClient {

  /** On an [[identitychaining.http.EmberClients.default]] HTTP client with the config's timeout, closed when the
    * resource is released.
    */
  def ember[F[_]: Async: Network](config: ChainingClientConfig): Resource[F, ChainingClient[F]] =
    EmberClients.default[F](timeout = config.timeout).map(client => new ChainingClient[F](config, client))
}
