package identitychaining.clientauth

import identitychaining.model.*
import identitychaining.oauth.ClientAuthMethod

/** A client whose credentials checked out. */
final case class AuthenticatedClient(id: ClientId, method: ClientAuthMethod) derives CanEqual
