package identitychaining.model.clientauth

import identitychaining.model.*
import identitychaining.model.oauth.ClientAuthMethod

/** A client whose credentials checked out. */
final case class AuthenticatedClient(id: ClientId, method: ClientAuthMethod) derives CanEqual
