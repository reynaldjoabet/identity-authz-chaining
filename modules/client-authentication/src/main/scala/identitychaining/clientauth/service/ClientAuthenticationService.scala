package identitychaining.clientauth.service

import cats.effect.Sync

import identitychaining.clientauth.domain.AuthenticatedClient
import identitychaining.core.domain.oauth.{BasicCredentials, ClientAuthMethod, OAuthError, TokenRequestForm}

/** Checks the client credentials of a token request. */
trait ClientAuthenticationService[F[_]] {

  /** Right(None) if the request carries no client credentials at all (a public client, or one that sent only
    * `client_id`): the endpoint decides whether that is allowed.
    */
  def authenticate(
      basic: Option[BasicCredentials],
      form: TokenRequestForm
  ): F[Either[OAuthError, Option[AuthenticatedClient]]]

  /** The `token_endpoint_auth_methods_supported` to publish. */
  def methods: List[ClientAuthMethod]
}

object ClientAuthenticationService {

  /** For an AS that authenticates no client: any credentials sent are an error, never silently ignored. */
  def none[F[_]: Sync]: ClientAuthenticationService[F] = new ClientAuthenticationService[F] {
    def authenticate(
        basic: Option[BasicCredentials],
        form: TokenRequestForm
    ): F[Either[OAuthError, Option[AuthenticatedClient]]] =
      Sync[F].pure {
        if (basic.isDefined || form.has("client_secret") || form.has("client_assertion"))
          Left(OAuthError.invalidClient("this endpoint does not authenticate clients", basic.isDefined))
        else Right(None)
      }
    def methods: List[ClientAuthMethod] = Nil
  }
}
