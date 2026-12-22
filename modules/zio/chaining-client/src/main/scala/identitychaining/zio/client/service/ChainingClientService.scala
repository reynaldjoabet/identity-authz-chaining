package identitychaining.zio.client.service

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import zio.{Clock, IO, URLayer, ZIO, ZLayer}

import identitychaining.client.config.ChainingClientConfig
import identitychaining.client.domain.{ChainingClientError, ClientCredentials, RemoteAuthorizationServer}
import identitychaining.client.service.{ChainingRules, ClientAuthenticationParameters}
import identitychaining.core.domain.*
import identitychaining.core.domain.jwtgrant.{AccessTokenRequest, AccessTokenResponse}
import identitychaining.core.domain.tokenexchange.{ExchangeTarget, TokenExchangeRequest, TokenExchangeResponse}
import identitychaining.zio.core.service.OutgoingHttpService

/** The client side of RFC 10092, for a client in domain A: find B's AS, exchange a token at A's AS for a JWT grant, and
  * present the grant at B's AS for an access token.
  *
  * [[chain]] does all three. [[exchange]] and [[requestAccessToken]] are the single steps, for callers that find B's AS
  * some other way.
  *
  * @param http
  *   how requests are sent, e.g. `identitychaining.zio.http.client.ZioHttpOutgoingHttpService.live`
  */
final class ChainingClientService(config: ChainingClientConfig, http: OutgoingHttpService) {

  /** How this client finds other ASes, over the same [[identitychaining.zio.core.service.OutgoingHttpService]], with
    * the same limits.
    */
  val discovery: DiscoveryService = DiscoveryService(http, config.maxBodyBytes, config.timeout)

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
  ): IO[ChainingClientError, AccessTokenResponse] =
    for {
      domainB <- authorizationServerFor(resource)
      target  <- ZIO.fromEither(ChainingRules.resourceUri(domainB.issuer))
      grant   <- exchange(subjectToken, config.subjectTokenType, ExchangeTarget.ByResource(target), scope)
      api     <- ZIO.fromEither(ChainingRules.resourceUri(resource))
      token   <- requestAccessToken(domainB, grant.jwtAuthorizationGrant, scope, Some(api))
    } yield token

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
  ): IO[ChainingClientError, TokenExchangeResponse] = {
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
  ): IO[ChainingClientError, AccessTokenResponse] =
    for {
      credentials <- ZIO
        .fromOption(config.domainBCredentials.get(domainB.issuer))
        .orElseFail(ChainingRules.noCredentials(domainB.issuer))
      request = AccessTokenRequest(jwtAuthorizationGrant, scope, resource)
      response <- post[AccessTokenResponse](domainB, credentials, request.toForm)
      bearer   <- ZIO.fromEither(ChainingRules.requireBearer(response))
    } yield bearer

  /** RFC 10092 section 2.2: the static mapping first, then the resource's RFC 9728 metadata. */
  private def authorizationServerFor(resource: HttpsUrl): IO[ChainingClientError, RemoteAuthorizationServer] =
    config.staticAuthorizationServers.get(resource) match {
      case Some(as) => ZIO.succeed(as)
      case None     =>
        for {
          issuers <- discovery.authorizationServers(resource)
          issuer  <- ZIO.fromEither(ChainingRules.chooseIssuer(config, resource, issuers))
          as      <- discovery.authorizationServer(issuer)
        } yield as
    }

  private def post[A: JsonValueCodec](
      as: RemoteAuthorizationServer,
      credentials: ClientCredentials,
      params: List[(String, String)]
  ): IO[ChainingClientError, A] =
    for {
      now            <- Clock.instant
      client         <- ZIO.succeed(ClientAuthenticationParameters.of(as, credentials, config.assertionLifetime, now))
      (status, body) <- http
        .postForm(as.tokenEndpoint, params ++ client.form, client.basic, config.maxBodyBytes, config.timeout)
        .mapError(ChainingClientError.Transport(_))
      response <- ZIO.fromEither(ChainingRules.readTokenResponse[A](status, body))
    } yield response
}

object ChainingClientService {
  val layer: URLayer[ChainingClientConfig & OutgoingHttpService, ChainingClientService] =
    ZLayer.fromFunction(ChainingClientService(_, _))
}
