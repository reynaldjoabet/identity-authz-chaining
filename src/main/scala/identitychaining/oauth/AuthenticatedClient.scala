package identitychaining.oauth

import identitychaining.model.*

/** A client whose credentials checked out. */
final case class AuthenticatedClient(id: ClientId, method: TokenEndpointAuthMethod) derives CanEqual
