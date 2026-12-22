package identitychaining.clientauth.service

import identitychaining.clientauth.domain.AuthenticatedClient
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, TokenRequestForm}

/** The checks every token request goes through, whatever its grant type. */
private[identitychaining] object TokenRequestRules {

  def checkGrantType(expected: GrantType, form: TokenRequestForm): Either[OAuthError, Unit] =
    form.required("grant_type").flatMap { g =>
      Either.cond(g == expected.value, (), OAuthError.unsupportedGrantType(s"unsupported grant_type $g"))
    }

  /** Refuses a client that did not authenticate, if it has to. */
  def requireClient(
      client: Option[AuthenticatedClient],
      required: Boolean,
      basic: Option[BasicCredentials]
  ): Either[OAuthError, Unit] =
    Either.cond(
      client.isDefined || !required,
      (),
      OAuthError.invalidClient("client authentication is required", basic.isDefined)
    )
}
