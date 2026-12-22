package identitychaining.client.service

import cats.data.EitherT
import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec

import identitychaining.client.config.ChainingClientConfig
import identitychaining.client.domain.{ChainingClientError, ClientCredentials, RemoteAuthorizationServer}
import identitychaining.core.domain.*
import identitychaining.core.domain.jwtgrant.{AccessTokenRequest, AccessTokenResponse}
import identitychaining.core.domain.tokenexchange.{ExchangeTarget, TokenExchangeRequest, TokenExchangeResponse}
import identitychaining.core.service.OutgoingHttpService

/** The client side of RFC 10092, for a client in domain A: find B's AS, exchange a token at A's AS for a JWT grant, and
  * present the grant at B's AS for an access token.
  *
  * [[chain]] does all three. [[exchange]] and [[requestAccessToken]] are the single steps, for callers that find B's AS
  * some other way.
  *
  * @param http
  *   how requests are sent, e.g. `identitychaining.http.client.Http4sOutgoingHttpService.ember(config.timeout)`
  */
final class ChainingClientService[F[_]: Sync](config: ChainingClientConfig, http: OutgoingHttpService[F]) {
  private type Result[A] = EitherT[F, ChainingClientError, A]

  /** How this client finds other ASes, over the same [[identitychaining.core.service.OutgoingHttpService]], with the
    * same limits.
    */
  val discovery: DiscoveryService[F] = DiscoveryService[F](http, config.maxBodyBytes, config.timeout)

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
      target  <- EitherT.fromEither[F](ChainingRules.resourceUri(domainB.issuer))
      grant   <- EitherT(exchange(subjectToken, config.subjectTokenType, ExchangeTarget.ByResource(target), scope))
      api     <- EitherT.fromEither[F](ChainingRules.resourceUri(resource))
      token   <- EitherT(requestAccessToken(domainB, grant.jwtAuthorizationGrant, scope, Some(api)))
    } yield token
    flow.value
  }

  /** Step 2 of RFC 10092 section 2.1: exchange the `subject_token` at domain A's AS for a JWT grant for B.
    *
    * @param target
    *   B's AS, as `resource` (by URI), `audience` (by a name A's AS knows) or both (section 2.3.1), e.g.
    *   `ExchangeTarget.ByResource(uri)`
    */
  def exchange(
      subjectToken: SubjectToken,
      subjectTokenType: TokenTypeId,
      target: ExchangeTarget,
      scope: Option[Set[Scope]] = None
  ): F[Either[ChainingClientError, TokenExchangeResponse]] = {
    val request = TokenExchangeRequest(subjectToken, subjectTokenType, target, scope)
    post[TokenExchangeResponse](config.domainA, config.domainACredentials, request.toForm)
  }

  /** Step 5 of RFC 10092 section 2.1: the access token request (RFC 7523 section 2.1) that presents the JWT
    * authorization grant to domain B's AS (section 2.4.1), authenticating with the credentials `domainBCredentials`
    * holds for it. A `token_type` other than Bearer is an
    * [[identitychaining.client.domain.ChainingClientError.InvalidResponse]], since this client cannot present any other
    * kind.
    */
  def requestAccessToken(
      domainB: RemoteAuthorizationServer,
      jwtAuthorizationGrant: Assertion,
      scope: Option[Set[Scope]] = None,
      resource: Option[ResourceUri] = None
  ): F[Either[ChainingClientError, AccessTokenResponse]] =
    config.domainBCredentials.get(domainB.issuer) match {
      case None              => ChainingRules.noCredentials(domainB.issuer).asLeft[AccessTokenResponse].pure[F]
      case Some(credentials) =>
        val request = AccessTokenRequest(jwtAuthorizationGrant, scope, resource)
        post[AccessTokenResponse](domainB, credentials, request.toForm).map(_.flatMap(ChainingRules.requireBearer))
    }

  /** RFC 10092 section 2.2: the static mapping first, then the resource's RFC 9728 metadata. */
  private def authorizationServerFor(resource: HttpsUrl): Result[RemoteAuthorizationServer] =
    config.staticAuthorizationServers.get(resource) match {
      case Some(as) => EitherT.rightT[F, ChainingClientError](as)
      case None     =>
        for {
          issuers <- EitherT(discovery.authorizationServers(resource))
          issuer  <- EitherT.fromEither[F](ChainingRules.chooseIssuer(config, resource, issuers))
          as      <- EitherT(discovery.authorizationServer(issuer))
        } yield as
    }

  private def post[A: JsonValueCodec](
      as: RemoteAuthorizationServer,
      credentials: ClientCredentials,
      params: List[(String, String)]
  ): F[Either[ChainingClientError, A]] =
    for {
      now    <- Clock[F].realTimeInstant
      client <- Sync[F].delay(ClientAuthenticationParameters.of(as, credentials, config.assertionLifetime, now))
      answer <- http.postForm(
        as.tokenEndpoint,
        params ++ client.form,
        client.basic,
        config.maxBodyBytes,
        config.timeout
      )
    } yield answer.leftMap(ChainingClientError.Transport(_)).flatMap(ChainingRules.readTokenResponse[A](_, _))
}
