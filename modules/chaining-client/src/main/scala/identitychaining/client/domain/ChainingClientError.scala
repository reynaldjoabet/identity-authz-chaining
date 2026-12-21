package identitychaining.client.domain

import identitychaining.core.domain.oauth.OAuthError

/** Why a [[identitychaining.client.service.ChainingClientService]] or
  * [[identitychaining.client.service.DiscoveryService]] call failed.
  */
enum ChainingClientError derives CanEqual {

  /** The request could not be made or the response not read: network, timeout, size. */
  case Transport(reason: String)

  /** The AS answered with an OAuth error (RFC 6749 section 5.2), with the HTTP status it was sent with. */
  case OAuth(error: OAuthError)

  /** The client's configuration does not allow the request, e.g. no credentials for that domain's AS, or no AS found
    * for the resource. Nothing was sent.
    */
  case NotConfigured(reason: String)

  /** The AS answered, but not as the specs say it must. */
  case InvalidResponse(reason: String)
}
