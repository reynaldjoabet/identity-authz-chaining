package identitychaining.service.client

import cats.data.EitherT
import cats.effect.{Async, Resource}
import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import fs2.io.net.Network
import org.http4s.client.Client
import org.http4s.UrlForm

import identitychaining.config.ChainingClientConfig
import identitychaining.http.client.{emberClient, postForm}
import identitychaining.model.*
import identitychaining.model.client.{ChainingClientError, ClientCredentials, RemoteAuthorizationServer}
import identitychaining.model.jwtgrant.{AccessTokenRequest, AccessTokenResponse}
import identitychaining.model.oauth.{AccessTokenType, OAuthError}
import identitychaining.model.tokenexchange.{TokenExchangeRequest, TokenExchangeResponse}

/** The client side of RFC 10092, for a client in domain A: find B's AS, exchange a token at A's AS for a JWT grant, and
  * present the grant at B's AS for an access token.
  *
  * [[chain]] does all three. [[exchange]] and [[requestAccessToken]] are the single steps, for callers that find B's AS
  * some other way.
  */
final class ChainingClientService[F[_]: Async](config: ChainingClientConfig, client: Client[F]) {
  import ChainingClientError.*

  private type Result[A] = EitherT[F, ChainingClientError, A]

  private val clientAuth = new ClientAuthenticationParametersService[F](config.assertionLifetime)

  /** How this client finds other ASes, with the same HTTP client and limits. */
  val discovery: DiscoveryService[F] = new DiscoveryService[F](client, config.maxBodyBytes, config.timeout)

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
  ): F[Either[ChainingClientError, AccessTokenResponse]] = {
    val flow: Result[AccessTokenResponse] = for {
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
  ): F[Either[ChainingClientError, TokenExchangeResponse]] =
    if (resource.isEmpty && audience.isEmpty)
      NotConfigured("resource or audience is required").asLeft[TokenExchangeResponse].pure[F]
    else {
      val request = TokenExchangeRequest(subjectToken, subjectTokenType, resource, audience, scope)
      post[TokenExchangeResponse](config.domainA, config.domainACredentials, request.toForm)
    }

  /** Step 5 of RFC 10092 section 2.1: the access token request (RFC 7523 section 2.1) that presents the JWT
    * authorization grant to domain B's AS (section 2.4.1), authenticating with the credentials `domainBCredentials`
    * holds for it. A `token_type` other than Bearer is an
    * [[identitychaining.model.client.ChainingClientError.InvalidResponse]], since this client cannot present any other
    * kind.
    */
  def requestAccessToken(
      domainB: RemoteAuthorizationServer,
      jwtAuthorizationGrant: Assertion,
      scope: Option[Set[Scope]] = None,
      resource: Option[ResourceUri] = None
  ): F[Either[ChainingClientError, AccessTokenResponse]] =
    config.domainBCredentials.get(domainB.issuer) match {
      case None => NotConfigured(s"no credentials for ${domainB.issuer}").asLeft[AccessTokenResponse].pure[F]
      case Some(credentials) =>
        val request = AccessTokenRequest(jwtAuthorizationGrant, scope, resource)
        post[AccessTokenResponse](domainB, credentials, request.toForm).map(_.flatMap { response =>
          // This client sends tokens only as `Authorization: Bearer`; a DPoP or PoP token would need a proof it
          // cannot make.
          Either.cond(
            response.tokenType.sameAs(AccessTokenType.Bearer),
            response,
            InvalidResponse(s"token_type is ${response.tokenType}: this client uses only Bearer tokens (RFC 6750)")
          )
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

  private def post[A: JsonValueCodec](
      as: RemoteAuthorizationServer,
      credentials: ClientCredentials,
      params: List[(String, String)]
  ): F[Either[ChainingClientError, A]] =
    clientAuth.of(as, credentials).flatMap { case (extra, header) =>
      val form = UrlForm((params ++ extra)*)
      client
        .postForm(as.tokenEndpoint, form, header, config.maxBodyBytes, config.timeout)
        .map(_.leftMap(Transport(_)).flatMap { case (status, body) => read[A](status, body) })
    }

  /** The token endpoint's answer: successful (RFC 6749 section 5.1) or not (section 5.2). */
  private def read[A: JsonValueCodec](status: Int, body: Array[Byte]): Either[ChainingClientError, A] =
    if (status == 200)
      readJson[A](body).leftMap(e => InvalidResponse(s"token response: $e"))
    else
      readJson[OAuthError](body) match {
        case Right(e) => Left(ChainingClientError.OAuth(e.copy(status = status)))
        case Left(_)  => Left(InvalidResponse(s"token endpoint returned $status"))
      }
}

object ChainingClientService {

  /** On an [[identitychaining.http.client.emberClient]] with the config's timeout, closed when the resource is
    * released.
    */
  def ember[F[_]: Async: Network](config: ChainingClientConfig): Resource[F, ChainingClientService[F]] =
    emberClient[F](timeout = config.timeout).map(client => new ChainingClientService[F](config, client))
}
