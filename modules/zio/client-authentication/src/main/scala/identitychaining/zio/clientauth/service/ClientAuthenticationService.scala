package identitychaining.zio.clientauth.service

import zio.{IO, ULayer, ZIO, ZLayer}

import identitychaining.clientauth.domain.AuthenticatedClient
import identitychaining.clientauth.service.ClientAuthenticationRules
import identitychaining.core.domain.oauth.{BasicCredentials, ClientAuthMethod, OAuthError, TokenRequestForm}

/** Checks the client credentials of a token request. */
trait ClientAuthenticationService {

  /** None if the request carries no client credentials at all (a public client, or one that sent only `client_id`): the
    * endpoint decides whether that is allowed.
    */
  def authenticate(
      basic: Option[BasicCredentials],
      form: TokenRequestForm
  ): IO[OAuthError, Option[AuthenticatedClient]]

  /** The `token_endpoint_auth_methods_supported` to publish. */
  def methods: List[ClientAuthMethod]
}

object ClientAuthenticationService {

  /** For an AS that authenticates no client: any credentials sent are an error, never silently ignored. */
  val none: ClientAuthenticationService = new ClientAuthenticationService {
    def authenticate(
        basic: Option[BasicCredentials],
        form: TokenRequestForm
    ): IO[OAuthError, Option[AuthenticatedClient]] =
      ZIO.fromEither(ClientAuthenticationRules.refuseCredentials(basic, form)).as(None)
    def methods: List[ClientAuthMethod] = Nil
  }

  val noneLayer: ULayer[ClientAuthenticationService] = ZLayer.succeed(none)
}
